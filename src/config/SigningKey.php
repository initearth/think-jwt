<?php

declare(strict_types=1);

namespace Initearth\ThinkJwt\config;

use Initearth\ThinkJwt\enum\Algorithm;

final class SigningKey
{
    public bool $symmetric {
        get => $this->algorithm->requiresSymmetricSecret();
    }

    private string $secret;
    private ?string $edDsaPublicKeyBytes = null;

    public function __construct(
        public private(set) string $id,
        public private(set) Algorithm $algorithm,
        string $secret,
        public private(set) string $verificationKey,
    ) {
        $this->secret = $secret;
    }

    /**
     * 以该密钥计算 HMAC-SHA256；仅用于 HS256。
     */
    public function hmac(string $signingInput): string
    {
        return hash_hmac('sha256', $signingInput, $this->secret, true);
    }

    /**
     * @param array<string, JsonValue> $payload
     *
     * 以该密钥签发 JWT；签发密钥不外泄。
     */
    public function sign(array $payload): string
    {
        return \Firebase\JWT\JWT::encode($payload, $this->secret, $this->algorithm->value, $this->id);
    }

    public function verificationKeyBytes(): string
    {
        if ($this->algorithm !== Algorithm::EdDSA) {
            return $this->verificationKey;
        }

        if ($this->edDsaPublicKeyBytes === null) {
            $decoded = base64_decode(strtr($this->verificationKey, '-_', '+/'), true);
            $this->edDsaPublicKeyBytes = $decoded === false ? '' : $decoded;
        }

        return $this->edDsaPublicKeyBytes;
    }

    /**
     * 防止 var_dump / 序列化把私钥或 HMAC 密钥打印出来。
     *
     * @return array<string, mixed>
     */
    public function __debugInfo(): array
    {
        return [
            'id'              => $this->id,
            'algorithm'       => $this->algorithm->value,
            'secret'          => '***',
            'verificationKey' => $this->algorithm->requiresVerificationKey() ? '***' : '(same as secret)',
        ];
    }
}
