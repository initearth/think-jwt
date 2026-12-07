<?php

declare(strict_types=1);

namespace Initearth\ThinkJwt\infrastructure;

use Initearth\ThinkJwt\contract\IdGenerator;
use RuntimeException;
use Throwable;

/**
 * @internal
 */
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
