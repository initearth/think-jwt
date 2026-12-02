<?php

declare(strict_types=1);

namespace Initearth\ThinkJwt\Infrastructure\AtomicClaim;

use Stringable;

final class AtomicClaimResult
{
    public static function accepted(bool|string|object $result): bool
    {
        return match (true) {
            $result === true, $result === 'OK' => true,
            $result instanceof Stringable => (string) $result === 'OK',
            default => false,
        };
    }
}
