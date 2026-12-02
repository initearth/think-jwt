<?php

declare(strict_types=1);

namespace Initearth\ThinkJwt\Domain;

use DomainException;
use Firebase\JWT\BeforeValidException;
use Firebase\JWT\ExpiredException;
use Firebase\JWT\JWT;
use Firebase\JWT\Key;
use Firebase\JWT\SignatureInvalidException;
use Initearth\ThinkJwt\Config\JwtConfig;
use Initearth\ThinkJwt\Contracts\Clock;
use Initearth\ThinkJwt\Enums\JwtErrorCode;
use Initearth\ThinkJwt\Enums\TokenType;
use Initearth\ThinkJwt\Exception\JwtException;
use Initearth\ThinkJwt\ValueObject\Claims;
use InvalidArgumentException;
use Throwable;
use UnexpectedValueException;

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
        $key = $this->config->keys->active();
        $previousLeeway = JWT::$leeway;

        try {
            JWT::$leeway = $this->config->leeway;

            return JWT::encode(
                $claims->toPayload(),
                $key->secret,
                $key->algorithm->value,
                $key->id,
            );
        } catch (Throwable $e) {
            throw JwtException::of(JwtErrorCode::EncryptError, $e);
        } finally {
            JWT::$leeway = $previousLeeway;
        }
    }

    public function decode(string $token, TokenType $expectedType): Claims
    {
        $header = $this->headers->inspect($token);
        $key = $this->config->keys->find($header->keyId);
        if ($key === null) {
            throw JwtException::of(JwtErrorCode::TokenKeyIdInvalid);
        }
        if ($key->algorithm !== $header->algorithm) {
            throw JwtException::of(JwtErrorCode::TokenAlgorithmInvalid);
        }

        $previousLeeway = JWT::$leeway;
        $previousTimestamp = JWT::$timestamp;

        try {
            JWT::$leeway = $this->config->leeway;
            JWT::$timestamp = $this->clock->now();
            $payload = JWT::decode($token, new Key($key->verificationKey, $key->algorithm->value));
        } catch (SignatureInvalidException $e) {
            throw JwtException::of(JwtErrorCode::SignatureInvalid, $e);
        } catch (ExpiredException $e) {
            throw JwtException::of(JwtErrorCode::TokenExpired, $e);
        } catch (BeforeValidException $e) {
            throw JwtException::of(JwtErrorCode::TokenNotYetValid, $e);
        } catch (InvalidArgumentException $e) {
            throw JwtException::of(JwtErrorCode::KeyInvalid, $e);
        } catch (DomainException $e) {
            throw JwtException::of(JwtErrorCode::TokenDomain, $e);
        } catch (UnexpectedValueException $e) {
            throw JwtException::of(JwtErrorCode::InvalidToken, $e);
        } finally {
            JWT::$leeway = $previousLeeway;
            JWT::$timestamp = $previousTimestamp;
        }

        $claims = Claims::fromPayload($payload, $this->config);
        if ($claims->type !== $expectedType) {
            throw JwtException::of(JwtErrorCode::TokenTypeInvalid);
        }

        return $claims;
    }
}
