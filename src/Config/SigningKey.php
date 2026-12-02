<?php

declare(strict_types=1);

namespace Initearth\ThinkJwt\Config;

use Initearth\ThinkJwt\Enums\Algorithm;

final readonly class SigningKey
{
    public function __construct(
        public string $id,
        public Algorithm $algorithm,
        public string $secret,
        public string $verificationKey,
    ) {
    }
}
