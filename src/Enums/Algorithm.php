<?php

declare(strict_types=1);

namespace Initearth\ThinkJwt\Enums;

enum Algorithm: string
{
    case HS256 = 'HS256';
    case RS256 = 'RS256';
    case EdDSA = 'EdDSA';

    public function requiresSymmetricSecret(): bool
    {
        return $this === self::HS256;
    }
}
