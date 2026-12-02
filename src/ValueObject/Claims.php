<?php

declare(strict_types=1);

namespace Initearth\ThinkJwt\ValueObject;

use Initearth\ThinkJwt\Config\JwtConfig;
use Initearth\ThinkJwt\Enums\JwtErrorCode;
use Initearth\ThinkJwt\Enums\TokenMode;
use Initearth\ThinkJwt\Enums\TokenType;
use Initearth\ThinkJwt\Exception\JwtException;

final readonly class Claims
{
    /**
     * @param array<string, mixed> $data
     */
    public function __construct(
        public string $subject,
        public TokenType $type,
        public TokenMode $mode,
        public string $jwtId,
        public string $sessionId,
        public int $issuedAt,
        public int $notBefore,
        public int $expiration,
        public int $absoluteExpiresAt,
        public string $issuer,
        public string $audience,
        public array $data,
    ) {
    }

    /**
     * @return array<string, mixed>
     */
    public function toPayload(): array
    {
        return [
            'typ' => $this->type->value,
            'mode' => $this->mode->value,
            'jti' => $this->jwtId,
            'sid' => $this->sessionId,
            'sub' => $this->subject,
            'iat' => $this->issuedAt,
            'nbf' => $this->notBefore,
            'exp' => $this->expiration,
            'abs' => $this->absoluteExpiresAt,
            'iss' => $this->issuer,
            'aud' => $this->audience,
            'data' => $this->data,
        ];
    }

    public static function fromPayload(mixed $payload, JwtConfig $config): self
    {
        $values = is_object($payload) ? (array) $payload : $payload;
        if (!is_array($values)) {
            throw JwtException::of(JwtErrorCode::PayloadInvalid);
        }

        $type = TokenType::tryFrom(self::stringValue($values['typ'] ?? null));
        $mode = TokenMode::tryFrom(self::stringValue($values['mode'] ?? null));
        $subject = self::stringValue($values['sub'] ?? null);
        $jwtId = self::stringValue($values['jti'] ?? null);
        $sessionId = self::stringValue($values['sid'] ?? null);
        $issuer = self::stringValue($values['iss'] ?? null);
        $audience = self::stringValue($values['aud'] ?? null);

        if ($type === null || $mode === null || $subject === '' || strlen($subject) > 256
            || self::isInvalidId($jwtId) || self::isInvalidId($sessionId)) {
            throw JwtException::of(JwtErrorCode::PayloadInvalid);
        }
        if ($issuer !== $config->issuer) {
            throw JwtException::of(JwtErrorCode::IssuerInvalid);
        }
        if ($audience !== $config->audience) {
            throw JwtException::of(JwtErrorCode::AudienceInvalid);
        }

        $issuedAt = self::intValue($values['iat'] ?? null);
        $notBefore = self::intValue($values['nbf'] ?? null);
        $expiration = self::intValue($values['exp'] ?? null);
        $absoluteExpiresAt = self::intValue($values['abs'] ?? null);
        if ($issuedAt <= 0 || $notBefore <= 0 || $expiration <= $notBefore
            || $absoluteExpiresAt < $expiration) {
            throw JwtException::of(JwtErrorCode::PayloadInvalid);
        }

        $data = $values['data'] ?? [];
        if ($data instanceof \stdClass) {
            $data = (array) $data;
        }
        if (!is_array($data)) {
            throw JwtException::of(JwtErrorCode::PayloadInvalid);
        }

        $normalized = [];
        foreach ($data as $key => $value) {
            $normalized[(string) $key] = $value;
        }

        return new self(
            $subject,
            $type,
            $mode,
            $jwtId,
            $sessionId,
            $issuedAt,
            $notBefore,
            $expiration,
            $absoluteExpiresAt,
            $issuer,
            $audience,
            $normalized,
        );
    }

    private static function stringValue(mixed $value): string
    {
        return is_string($value) ? $value : '';
    }

    private static function intValue(mixed $value): int
    {
        return is_int($value) ? $value : 0;
    }

    private static function isInvalidId(string $id): bool
    {
        return preg_match('/^[A-Za-z0-9_-]{1,128}$/', $id) !== 1;
    }
}
