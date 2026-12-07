<?php

declare(strict_types=1);

namespace tests\Support;

use Initearth\ThinkJwt\contract\IdGenerator;

final class SequentialIdGenerator implements IdGenerator
{
    private int $counter = 0;

    public function generate(): string
    {
        return str_pad((string) ++$this->counter, 32, '0', STR_PAD_LEFT);
    }
}
