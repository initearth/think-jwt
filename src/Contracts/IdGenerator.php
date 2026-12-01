<?php

declare(strict_types=1);

namespace Initearth\ThinkJwt\Contracts;

interface IdGenerator
{
    public function generate(): string;
}
