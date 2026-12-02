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
        return match ($this) {
            self::HS256 => true,
            self::RS256, self::EdDSA => false,
        };
    }

    public function requiresVerificationKey(): bool
    {
        return !$this->requiresSymmetricSecret();
    }
}
