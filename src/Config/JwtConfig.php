<?php

declare(strict_types=1);

namespace Initearth\ThinkJwt\Config;

use Initearth\ThinkJwt\Enums\Algorithm;
use Initearth\ThinkJwt\Enums\JwtErrorCode;
use Initearth\ThinkJwt\Exception\JwtException;
use Throwable;

final readonly class JwtConfig
{
    public function __construct(
        public KeyRing $keys,
        public int $accessTtl,
        public int $refreshTtl,
        public int $absoluteSessionTtl,
        public int $leeway,
        public string $issuer,
        public string $audience,
    ) {
        if ($accessTtl <= 0 || $refreshTtl <= 0 || $absoluteSessionTtl <= 0 || $leeway < 0) {
            throw JwtException::of(JwtErrorCode::ConfigInvalid);
        }
        if ($refreshTtl <= $accessTtl || $absoluteSessionTtl < $refreshTtl) {
            throw JwtException::of(JwtErrorCode::ConfigInvalid);
        }
        if ($issuer === '' || $audience === '') {
            throw JwtException::of(JwtErrorCode::ConfigInvalid);
        }
    }

    /**
     * @param array<string, mixed> $config
     */
    public static function fromArray(array $config): self
    {
        try {
            $activeId = self::stringValue($config['active_key_id'] ?? '');
            $rawKeys = $config['keys'] ?? null;
            if (!is_array($rawKeys) || $rawKeys === []) {
                throw JwtException::of(JwtErrorCode::KeyInvalid);
            }

            $keys = [];
            foreach ($rawKeys as $id => $rawKey) {
                if (!is_string($id) || $id === '' || !is_array($rawKey)) {
                    throw JwtException::of(JwtErrorCode::KeyInvalid);
                }

                $algorithm = Algorithm::tryFrom(self::stringValue($rawKey['algorithm'] ?? ''));
                $secret = self::stringValue($rawKey['secret'] ?? '');
                if ($algorithm === null || $secret === '') {
                    throw JwtException::of(JwtErrorCode::KeyInvalid);
                }
                if ($algorithm->requiresSymmetricSecret() && strlen($secret) < 32) {
                    throw JwtException::of(JwtErrorCode::KeyInvalid);
                }

                $keys[$id] = new SigningKey($id, $algorithm, $secret);
            }

            return new self(
                new KeyRing($activeId, $keys),
                self::positiveInt($config['access_ttl'] ?? null),
                self::positiveInt($config['refresh_ttl'] ?? null),
                self::positiveInt($config['absolute_session_ttl'] ?? null),
                self::nonNegativeInt($config['leeway'] ?? 0),
                self::stringValue($config['issuer'] ?? ''),
                self::stringValue($config['audience'] ?? ''),
            );
        } catch (JwtException $e) {
            throw $e;
        } catch (Throwable $e) {
            throw JwtException::of(JwtErrorCode::ConfigInvalid, $e);
        }
    }

    private static function stringValue(mixed $value): string
    {
        if (is_string($value)) {
            return $value;
        }
        if (is_int($value) || is_float($value)) {
            return (string) $value;
        }

        throw JwtException::of(JwtErrorCode::ConfigInvalid);
    }

    private static function positiveInt(mixed $value): int
    {
        if (is_int($value) && $value > 0) {
            return $value;
        }
        if (is_string($value) && ctype_digit($value) && (int) $value > 0) {
            return (int) $value;
        }

        throw JwtException::of(JwtErrorCode::ConfigInvalid);
    }

    private static function nonNegativeInt(mixed $value): int
    {
        if ($value === null) {
            return 0;
        }
        if (is_int($value) && $value >= 0) {
            return $value;
        }
        if (is_string($value) && ctype_digit($value)) {
            return (int) $value;
        }

        throw JwtException::of(JwtErrorCode::ConfigInvalid);
    }
}
