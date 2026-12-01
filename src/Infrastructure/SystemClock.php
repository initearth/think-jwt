<?php

declare(strict_types=1);

namespace Initearth\ThinkJwt\Infrastructure;

use Initearth\ThinkJwt\Contracts\Clock;

final readonly class SystemClock implements Clock
{
    public function now(): int
    {
        return time();
    }
}
