<?php

declare(strict_types=1);

namespace Initearth\ThinkJwt\Domain;

use Firebase\JWT\JWT;
use Initearth\ThinkJwt\Config\JwtConfig;
use Initearth\ThinkJwt\Config\SigningKey;
use Initearth\ThinkJwt\Contracts\Clock;
use Initearth\ThinkJwt\Enums\Algorithm;
use Initearth\ThinkJwt\Enums\JwtErrorCode;
use Initearth\ThinkJwt\Enums\TokenMode;
use Initearth\ThinkJwt\Enums\TokenType;
use Initearth\ThinkJwt\Exception\JwtException;
use Initearth\ThinkJwt\ValueObject\Claims;
use JsonException;
use SodiumException;
use Throwable;

/**
 * 无静态可变状态的 JWT 编解码器。
 *
 * 签名校验与时间戳校验全部基于注入的 Clock，绝不改写 JWT::$leeway / JWT::$timestamp，
 * 因此可在 Think-Swoole 常驻内存与协程环境中安全复用。
 */
final readonly class TokenDecoder
{
    public function __construct(
        private JwtConfig $config,
        private HeaderInspector $headers,
        private Clock $clock,
    ) {
    }

    public function encode(Claims $claims): string
    {
        $key = $this->config->keys->active;

        try {
            return JWT::encode(
                $claims->toPayload(),
                $key->secret,
                $key->algorithm->value,
                $key->id,
            );
        } catch (Throwable $e) {
            throw JwtException::of(JwtErrorCode::EncryptError, $e);
        }
    }

    public function decode(string $token, TokenType $expectedType): Claims
    {
        return $this->decodeInternal($token, $expectedType, false);
    }

    public function decodeForRevocation(string $token, TokenType $expectedType): Claims
    {
        return $this->decodeInternal($token, $expectedType, true);
    }

    private function decodeInternal(string $token, TokenType $expectedType, bool $skipExpiration): Claims
    {
        $header = $this->headers->inspect($token);
        $key    = $this->config->keys->find($header->keyId);
        if ($key === null) {
            throw JwtException::of(JwtErrorCode::TokenKeyIdInvalid);
        }
        if ($key->algorithm !== $header->algorithm) {
            throw JwtException::of(JwtErrorCode::TokenAlgorithmInvalid);
        }

        $segments = explode('.', $token);
        $signature = self::decodeBase64Url($segments[2] ?? '');
        if ($signature === '') {
            throw JwtException::of(JwtErrorCode::InvalidToken);
        }

        $this->verifySignature($segments[0] . '.' . $segments[1], $signature, $key);

        try {
            $payload = json_decode(self::decodeBase64Url($segments[1]), true, 512, JSON_THROW_ON_ERROR);
        } catch (JsonException $e) {
            throw JwtException::of(JwtErrorCode::InvalidToken, $e);
        }
        if (!is_array($payload)) {
            throw JwtException::of(JwtErrorCode::PayloadInvalid);
        }

        /** @var array<string, JsonValue> $payload */
        $claims = Claims::fromPayload($payload, $this->config);
        $this->assertTemporalValidity($claims, $skipExpiration);
        $this->assertMode($claims);

        if ($claims->type !== $expectedType) {
            throw JwtException::of(JwtErrorCode::TokenTypeInvalid);
        }

        return $claims;
    }

    private function verifySignature(string $signingInput, string $signature, SigningKey $key): void
    {
        $valid = match ($key->algorithm) {
            Algorithm::HS256 => hash_equals(
                hash_hmac('sha256', $signingInput, $key->secret, true),
                $signature,
            ),
            Algorithm::RS256 => openssl_verify(
                $signingInput,
                $signature,
                $key->verificationKey,
                OPENSSL_ALGO_SHA256,
            ) === 1,
            Algorithm::EdDSA => $this->verifyEdDsa($signingInput, $signature, $key),
        };

        if (!$valid) {
            throw JwtException::of(JwtErrorCode::SignatureInvalid);
        }
    }

    private function verifyEdDsa(string $signingInput, string $signature, SigningKey $key): bool
    {
        $publicKey = $key->verificationKeyBytes();
        if (!extension_loaded('sodium') || $signature === '' || $publicKey === '') {
            return false;
        }

        try {
            return sodium_crypto_sign_verify_detached($signature, $signingInput, $publicKey);
        } catch (SodiumException) {
            return false;
        }
    }

    private function assertTemporalValidity(Claims $claims, bool $skipExpiration): void
    {
        $now    = $this->clock->now();
        $leeway = $this->config->leeway;

        if ($claims->notBefore > $now + $leeway || $claims->issuedAt > $now + $leeway) {
            throw JwtException::of(JwtErrorCode::TokenNotYetValid);
        }
        if (!$skipExpiration && $now - $leeway >= $claims->expiration) {
            throw JwtException::of(JwtErrorCode::TokenExpired);
        }
    }

    private function assertMode(Claims $claims): void
    {
        if ($claims->mode !== $this->config->mode) {
            throw JwtException::of(JwtErrorCode::TokenModeInvalid);
        }
        if ($this->config->mode === TokenMode::AccessOnly && $claims->isRefresh) {
            throw JwtException::of(JwtErrorCode::RefreshDisabled);
        }
    }

    private static function decodeBase64Url(string $value): string
    {
        $decoded = base64_decode(strtr($value, '-_', '+/'), true);

        return $decoded === false ? '' : $decoded;
    }
}
