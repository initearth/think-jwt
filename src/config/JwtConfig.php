<?php

declare(strict_types=1);

namespace Initearth\ThinkJwt\config;

use Initearth\ThinkJwt\enum\Algorithm;
use Initearth\ThinkJwt\enum\AtomicClaimDriverType;
use Initearth\ThinkJwt\enum\JwtErrorCode;
use Initearth\ThinkJwt\enum\TokenMode;
use Initearth\ThinkJwt\exception\JwtException;
use OpenSSLAsymmetricKey;
use Throwable;

final class JwtConfig
{
    public bool $refreshEnabled {
        get => $this->mode === TokenMode::AccessRefresh;
    }

    public function __construct(
        public private(set) KeyRing $keys,
        public private(set) int $accessTtl,
        public private(set) int $refreshTtl,
        public private(set) int $absoluteSessionTtl,
        public private(set) int $leeway,
        public private(set) string $issuer,
        public private(set) string $audience,
        public private(set) TokenMode $mode,
        public private(set) AtomicClaimDriverType $atomicClaimDriver,
    ) {
        $ttlRelationsValid = match ($mode) {
            TokenMode::AccessOnly => $absoluteSessionTtl >= $accessTtl,
            TokenMode::AccessRefresh => $refreshTtl > $accessTtl && $absoluteSessionTtl >= $refreshTtl,
        };

        if ($accessTtl <= 0 || $refreshTtl <= 0 || $absoluteSessionTtl <= 0
            || $leeway < 0 || $leeway > self::maxLeeway($accessTtl)
            || $issuer === '' || $audience === '' || !$ttlRelationsValid) {
            throw JwtException::of(JwtErrorCode::ConfigInvalid);
        }
    }

    /**
     * @param array<string, JsonValue> $config
     */
    public static function fromArray(array $config): self
    {
        try {
            $activeId = self::stringValue($config['active_key_id'] ?? '');
            $rawKeys  = $config['keys'] ?? null;
            if (!is_array($rawKeys) || $rawKeys === []) {
                throw JwtException::of(JwtErrorCode::KeyInvalid);
            }

            $mode   = TokenMode::tryFrom(self::stringValue($config['token_mode'] ?? TokenMode::AccessOnly->value));
            $driver = AtomicClaimDriverType::tryFrom(
                strtolower(trim(self::stringValue($config['atomic_claim_driver'] ?? ''))),
            );
            if ($mode === null || $driver === null) {
                throw JwtException::of(JwtErrorCode::ConfigInvalid);
            }

            $keys = [];
            /** @var array<int|string, JsonValue> $rawKeys */
            foreach ($rawKeys as $id => $rawKey) {
                if (!is_string($id) || $id === '' || !is_array($rawKey)) {
                    throw JwtException::of(JwtErrorCode::KeyInvalid);
                }

                /** @var array<string, JsonValue> $rawKey */
                $algorithm = Algorithm::tryFrom(self::stringValue($rawKey['algorithm'] ?? ''));
                $secret    = self::stringValue($rawKey['secret'] ?? '');
                if ($algorithm === null || $secret === '') {
                    throw JwtException::of(JwtErrorCode::KeyInvalid);
                }

                $verificationKey = $algorithm->requiresVerificationKey()
                    ? self::stringValue($rawKey['public_key'] ?? '')
                    : $secret;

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
                $driver,
            );
        } catch (JwtException $e) {
            throw $e;
        } catch (Throwable $e) {
            throw JwtException::of(JwtErrorCode::ConfigInvalid, $e);
        }
    }

    private static function validateKey(Algorithm $algorithm, string $secret, string $verificationKey): void
    {
        $valid = match ($algorithm) {
            Algorithm::HS256 => strlen($secret) >= 32,
            Algorithm::EdDSA => self::validEdDsaPair($secret, $verificationKey),
            Algorithm::RS256 => self::validRsaPair($secret, $verificationKey),
        };

        if (!$valid) {
            throw JwtException::of(JwtErrorCode::KeyInvalid);
        }
    }

    private static function validEdDsaPair(string $secret, string $verificationKey): bool
    {
        if (!extension_loaded('sodium')) {
            return false;
        }

        $secretBytes = self::decodeBase64Url($secret);
        $publicBytes = self::decodeBase64Url($verificationKey);
        if (strlen($secretBytes) !== SODIUM_CRYPTO_SIGN_SECRETKEYBYTES
            || strlen($publicBytes) !== SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES) {
            return false;
        }

        // 配置阶段即校验公私钥配对，避免运行期验签统一报 SignatureInvalid。
        return hash_equals(
            sodium_crypto_sign_publickey_from_secretkey($secretBytes),
            $publicBytes,
        );
    }

    private static function validRsaPair(string $secret, string $verificationKey): bool
    {
        if ($secret === '' || $verificationKey === '') {
            return false;
        }

        $private = openssl_pkey_get_private($secret);
        $public  = openssl_pkey_get_public($verificationKey);
        if (!$private instanceof OpenSSLAsymmetricKey || !$public instanceof OpenSSLAsymmetricKey) {
            return false;
        }

        $privateDetails = openssl_pkey_get_details($private);
        $publicDetails  = openssl_pkey_get_details($public);
        if ($privateDetails === false || $publicDetails === false) {
            return false;
        }

        $privateKeyMaterial = $privateDetails['key'] ?? null;
        $publicKeyMaterial  = $publicDetails['key'] ?? null;

        return ($privateDetails['type'] ?? null) === OPENSSL_KEYTYPE_RSA
            && ($publicDetails['type'] ?? null) === OPENSSL_KEYTYPE_RSA
            && ($privateDetails['bits'] ?? 0) >= 2048
            && ($publicDetails['bits'] ?? 0) >= 2048
            && is_string($privateKeyMaterial)
            && is_string($publicKeyMaterial)
            && hash_equals($privateKeyMaterial, $publicKeyMaterial);
    }

    private static function decodeBase64Url(string $key): string
    {
        // EdDSA 密钥必须是单行 base64url；多行内容不再静默取末行。
        $trimmed = trim(str_replace(["\r", "\n"], '', $key));
        if ($trimmed === '' || preg_match('/^[A-Za-z0-9_-]+$/', $trimmed) !== 1) {
            return '';
        }

        $decoded = base64_decode(strtr($trimmed, '-_', '+/'), true);

        return $decoded === false ? '' : $decoded;
    }

    private static function maxLeeway(int $accessTtl): int
    {
        return min(300, $accessTtl);
    }

    /**
     * @param JsonValue|null $value
     */
    private static function stringValue(int|float|string|bool|array|object|null $value): string
    {
        return match (true) {
            is_string($value) => $value,
            is_int($value), is_float($value) => (string) $value,
            default => throw JwtException::of(JwtErrorCode::ConfigInvalid),
        };
    }

    /**
     * @param JsonValue|null $value
     */
    private static function positiveInt(int|float|string|bool|array|object|null $value): int
    {
        return match (true) {
            is_int($value) && $value > 0 => $value,
            is_string($value) && ctype_digit($value) && (int) $value > 0 => (int) $value,
            default => throw JwtException::of(JwtErrorCode::ConfigInvalid),
        };
    }

    /**
     * @param JsonValue|null $value
     */
    private static function nonNegativeInt(int|float|string|bool|array|object|null $value): int
    {
        return match (true) {
            $value === null => 0,
            is_int($value) && $value >= 0 => $value,
            is_string($value) && ctype_digit($value) => (int) $value,
            default => throw JwtException::of(JwtErrorCode::ConfigInvalid),
        };
    }
}
