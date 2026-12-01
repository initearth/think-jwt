<?php

declare(strict_types=1);

namespace Initearth\ThinkJwt\Enums;

enum TokenType: string
{
    case Access = 'access';
    case Refresh = 'refresh';
}
