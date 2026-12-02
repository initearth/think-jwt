<?php

declare(strict_types=1);

namespace Initearth\ThinkJwt\Contracts;

use think\Request;

interface TokenExtractor
{
    public function extract(Request $request): string;
}
