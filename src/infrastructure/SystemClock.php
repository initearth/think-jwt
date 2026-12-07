<?php

declare(strict_types=1);

namespace Initearth\ThinkJwt\infrastructure;

use Initearth\ThinkJwt\contract\Clock;

/**
 * @internal
 */
final readonly class SystemClock implements Clock
{
    public function now(): int
    {
        return time();
    }
}
