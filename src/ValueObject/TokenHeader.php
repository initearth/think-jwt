<?php

declare(strict_types=1);

namespace Initearth\ThinkJwt\ValueObject;

use Initearth\ThinkJwt\Enums\Algorithm;

final readonly class TokenHeader
{
    public function __construct(
        public Algorithm $algorithm,
        public string $keyId,
    ) {
    }
}
