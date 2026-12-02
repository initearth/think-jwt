<?php

declare(strict_types=1);

namespace Initearth\ThinkJwt\Config;

use Initearth\ThinkJwt\Enums\Algorithm;
use Initearth\ThinkJwt\Enums\JwtErrorCode;
use Initearth\ThinkJwt\Enums\TokenMode;
use Initearth\ThinkJwt\Exception\JwtException;
use OpenSSLAsymmetricKey;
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
        public TokenMode $mode,
        public bool $requireAtomicTokenStore,
    ) {
        if ($accessTtl <= 0 || $refreshTtl <= 0 || $absoluteSessionTtl <= 0 || $leeway < 0) {
            throw JwtException::of(JwtErrorCode::ConfigInvalid);
        }
        if ($issuer === '' || $audience === '') {
            throw JwtException::of(JwtErrorCode::ConfigInvalid);
        }
        if ($mode === TokenMode::AccessOnly && $absoluteSessionTtl < $accessTtl) {
            throw JwtException::of(JwtErrorCode::ConfigInvalid);
        }
        if ($mode === TokenMode::AccessRefresh
            && ($refreshTtl <= $accessTtl || $absoluteSessionTtl < $refreshTtl)) {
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

            $mode = TokenMode::tryFrom(self::stringValue($config['token_mode'] ?? TokenMode::AccessOnly->value));
            if ($mode === null) {
                throw JwtException::of(JwtErrorCode::ConfigInvalid);
            }
            $requireAtomicTokenStore = self::boolValue($config['require_atomic_token_store'] ?? true);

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

                $verificationKey = $algorithm->requiresSymmetricSecret()
                    ? $secret
                    : self::stringValue($rawKey['public_key'] ?? '');

                self::validateKey($algorithm, $secret, $verificationKey);

                $keys[$id] = new SigningKey($id, $algorithm, $secret, $verificationKey);
            }

            return new self(
                new KeyRing($activeId, $keys),
                self::positiveInt($config['access_ttl'] ?? null),
                self::positiveInt($config['refresh_ttl'] ?? null),
                self::positiveInt($config['absolute_session_ttl'] ?? null),
                self::nonNegativeInt($config['leeway'] ?? 0),
                self::stringValue($config['issuer'] ?? ''),
                self::stringValue($config['audience'] ?? ''),
                $mode,
                $requireAtomicTokenStore,
            );
        } catch (JwtException $e) {
            throw $e;
        } catch (Throwable $e) {
            throw JwtException::of(JwtErrorCode::ConfigInvalid, $e);
        }
    }

    private static function validateKey(Algorithm $algorithm, string $secret, string $verificationKey): void
    {
        if ($algorithm->requiresSymmetricSecret()) {
            if (strlen($secret) < 32) {
                throw JwtException::of(JwtErrorCode::KeyInvalid);
            }

            return;
        }

        if ($secret === '' || $verificationKey === '') {
            throw JwtException::of(JwtErrorCode::KeyInvalid);
        }

        if ($algorithm === Algorithm::EdDSA) {
            if (!extension_loaded('sodium')) {
                throw JwtException::of(JwtErrorCode::KeyInvalid);
            }
            if (strlen(self::decodeKeyMaterial($secret)) !== 64
                || strlen(self::decodeKeyMaterial($verificationKey)) !== 32) {
                throw JwtException::of(JwtErrorCode::KeyInvalid);
            }

            return;
        }

        $private = openssl_pkey_get_private($secret);
        $public = openssl_pkey_get_public($verificationKey);
        if (!$private instanceof OpenSSLAsymmetricKey || !$public instanceof OpenSSLAsymmetricKey) {
            throw JwtException::of(JwtErrorCode::KeyInvalid);
        }

        $privateDetails = openssl_pkey_get_details($private);
        $publicDetails = openssl_pkey_get_details($public);
        if ($privateDetails === false || $publicDetails === false) {
            throw JwtException::of(JwtErrorCode::KeyInvalid);
        }

        $privateKeyMaterial = $privateDetails['key'] ?? null;
        $publicKeyMaterial = $publicDetails['key'] ?? null;
        if (($privateDetails['type'] ?? null) !== OPENSSL_KEYTYPE_RSA
            || ($publicDetails['type'] ?? null) !== OPENSSL_KEYTYPE_RSA
            || ($privateDetails['bits'] ?? 0) < 2048
            || ($publicDetails['bits'] ?? 0) < 2048
            || !is_string($privateKeyMaterial)
            || !is_string($publicKeyMaterial)
            || !hash_equals($privateKeyMaterial, $publicKeyMaterial)) {
            throw JwtException::of(JwtErrorCode::KeyInvalid);
        }
    }

    private static function decodeKeyMaterial(string $key): string
    {
        $lines = array_filter(explode("\n", $key));
        $encoded = (string) end($lines);
        $decoded = base64_decode(strtr($encoded, '-_', '+/'), true);

        return $decoded === false ? '' : $decoded;
    }

    private static function boolValue(mixed $value): bool
    {
        $parsed = filter_var($value, FILTER_VALIDATE_BOOL, FILTER_NULL_ON_FAILURE);
        if ($parsed === null) {
            throw JwtException::of(JwtErrorCode::ConfigInvalid);
        }

        return $parsed;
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
