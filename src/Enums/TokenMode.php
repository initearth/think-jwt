<?php

declare(strict_types=1);

namespace Initearth\ThinkJwt\Enums;

enum TokenMode: string
{
    case AccessOnly = 'access_only';
    case AccessRefresh = 'access_refresh';
}
