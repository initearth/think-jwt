<?php

declare(strict_types=1);

namespace Initearth\ThinkJwt\ValueObject;

use Initearth\ThinkJwt\Enums\Algorithm;

final class TokenHeader
{
    public function __construct(
        public private(set) Algorithm $algorithm,
        public private(set) string $keyId,
    ) {
    }
}
