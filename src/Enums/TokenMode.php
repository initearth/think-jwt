<?php

declare(strict_types=1);

namespace Initearth\ThinkJwt\Enums;

enum TokenMode: string
{
    case AccessOnly = 'access_only';
    case AccessRefresh = 'access_refresh';

    public function supportsRefresh(): bool
    {
        return match ($this) {
            self::AccessOnly => false,
            self::AccessRefresh => true,
        };
    }
}
