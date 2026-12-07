<?php

declare(strict_types=1);

namespace Initearth\ThinkJwt\valueobject;

use Initearth\ThinkJwt\config\JwtConfig;
use Initearth\ThinkJwt\enum\JwtErrorCode;
use Initearth\ThinkJwt\enum\TokenMode;
use Initearth\ThinkJwt\enum\TokenType;
use Initearth\ThinkJwt\exception\JwtException;
use stdClass;

final class Claims
{
    public bool $isAccess {
        get => $this->type->isAccess();
    }

    public bool $isRefresh {
        get => $this->type->isRefresh();
    }

    /**
     * @param array<string, JsonValue> $data
     */
    public function __construct(
        public private(set) string $subject,
        public private(set) TokenType $type,
        public private(set) TokenMode $mode,
        public private(set) string $jwtId,
        public private(set) string $sessionId,
        public private(set) int $issuedAt,
        public private(set) int $notBefore,
        public private(set) int $expiration,
        public private(set) int $absoluteExpiresAt,
        public private(set) string $issuer,
        public private(set) string $audience,
        public private(set) array $data,
    ) {
    }

    /**
     * @return array<string, JsonValue>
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

    /**
     * @param array<string, JsonValue>|object $payload
     */
    public static function fromPayload(array|object $payload, JwtConfig $config): self
    {
        /** @var array<string, JsonValue> $values */
        $values = is_object($payload) ? (array) $payload : $payload;

        $type      = TokenType::tryFrom(self::stringValue($values['typ'] ?? null));
        $mode      = TokenMode::tryFrom(self::stringValue($values['mode'] ?? null));
        $subject   = self::stringValue($values['sub'] ?? null);
        $jwtId     = self::stringValue($values['jti'] ?? null);
        $sessionId = self::stringValue($values['sid'] ?? null);
        $issuer    = self::stringValue($values['iss'] ?? null);
        $audience  = self::stringValue($values['aud'] ?? null);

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

        $issuedAt          = self::intValue($values['iat'] ?? null);
        $notBefore         = self::intValue($values['nbf'] ?? null);
        $expiration        = self::intValue($values['exp'] ?? null);
        $absoluteExpiresAt = self::intValue($values['abs'] ?? null);
        if ($issuedAt <= 0 || $notBefore <= 0 || $expiration <= $notBefore
            || $issuedAt > $expiration || $absoluteExpiresAt < $expiration) {
            throw JwtException::of(JwtErrorCode::PayloadInvalid);
        }

        $data = $values['data'] ?? [];
        if ($data instanceof stdClass) {
            $data = (array) $data;
        }
        if (!is_array($data)) {
            throw JwtException::of(JwtErrorCode::PayloadInvalid);
        }

        /** @var array<string, JsonValue> $data */
        /** @var array<string, JsonValue> $normalized */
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

    /**
     * @param JsonValue|null $value
     */
    private static function stringValue(int|float|string|bool|array|object|null $value): string
    {
        return is_string($value) ? $value : '';
    }

    /**
     * @param JsonValue|null $value
     */
    private static function intValue(int|float|string|bool|array|object|null $value): int
    {
        return is_int($value) ? $value : 0;
    }

    private static function isInvalidId(string $id): bool
    {
        return preg_match('/^[A-Za-z0-9_-]{1,128}$/', $id) !== 1;
    }
}
