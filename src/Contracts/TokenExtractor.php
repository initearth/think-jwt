<?php

declare(strict_types=1);

namespace Initearth\ThinkJwt\Contracts;

interface TokenExtractor
{
    public function extract(): string;
}
