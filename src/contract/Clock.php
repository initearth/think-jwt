<?php

declare(strict_types=1);

namespace Initearth\ThinkJwt\contract;

interface Clock
{
    public function now(): int;
}
