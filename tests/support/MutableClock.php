<?php

declare(strict_types=1);

namespace tests\Support;

use Initearth\ThinkJwt\contract\Clock;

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
