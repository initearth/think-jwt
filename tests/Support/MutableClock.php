<?php

declare(strict_types=1);

namespace Tests\Support;

use Initearth\ThinkJwt\Contracts\Clock;

final class MutableClock implements Clock
{
    public function __construct(public int $time)
    {
    }

    public function now(): int
    {
        return $this->time;
    }
}
