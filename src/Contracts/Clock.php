<?php

declare(strict_types=1);

namespace Initearth\ThinkJwt\Contracts;

interface Clock
{
    public function now(): int;
}
