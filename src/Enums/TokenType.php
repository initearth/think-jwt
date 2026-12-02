<?php

declare(strict_types=1);

namespace Initearth\ThinkJwt\Enums;

enum TokenType: string
{
    case Access = 'access';
    case Refresh = 'refresh';

    public function isAccess(): bool
    {
        return $this === self::Access;
    }

    public function isRefresh(): bool
    {
        return $this === self::Refresh;
    }
}
