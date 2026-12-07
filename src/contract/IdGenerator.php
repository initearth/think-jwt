<?php

declare(strict_types=1);

namespace Initearth\ThinkJwt\contract;

interface IdGenerator
{
    public function generate(): string;
}
