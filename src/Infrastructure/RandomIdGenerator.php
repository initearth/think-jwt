<?php

declare(strict_types=1);

namespace Initearth\ThinkJwt\Infrastructure;

use Initearth\ThinkJwt\Contracts\IdGenerator;
use RuntimeException;
use Throwable;

final readonly class RandomIdGenerator implements IdGenerator
{
    public function generate(): string
    {
        try {
            return bin2hex(random_bytes(16));
        } catch (Throwable $e) {
            throw new RuntimeException('Unable to generate token identifier.', 0, $e);
        }
    }
}
