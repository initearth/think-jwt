<?php

declare(strict_types=1);

namespace Initearth\ThinkJwt\Config;

use Initearth\ThinkJwt\Enums\Algorithm;

final class SigningKey
{
    public bool $symmetric {
        get => $this->algorithm->requiresSymmetricSecret();
    }

    public function __construct(
        public private(set) string $id,
        public private(set) Algorithm $algorithm,
        public private(set) string $secret,
        public private(set) string $verificationKey,
    ) {
    }

    public function verificationKeyBytes(): string
    {
        if ($this->algorithm !== Algorithm::EdDSA) {
            return $this->verificationKey;
        }

        $decoded = base64_decode(strtr($this->verificationKey, '-_', '+/'), true);

        return $decoded === false ? '' : $decoded;
    }
}
