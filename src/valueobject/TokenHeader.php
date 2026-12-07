<?php

declare(strict_types=1);

namespace Initearth\ThinkJwt\valueobject;

use Initearth\ThinkJwt\enum\Algorithm;

final class TokenHeader
{
    public function __construct(
        public private(set) Algorithm $algorithm,
        public private(set) string $keyId,
    ) {
    }
}
