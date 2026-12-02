<?php

declare(strict_types=1);

namespace Initearth\ThinkJwt\Infrastructure\AtomicClaim;

final class AtomicClaimResult
{
    public static function accepted(mixed $result): bool
    {
        if ($result === true || $result === 'OK') {
            return true;
        }

        return is_object($result)
            && method_exists($result, '__toString')
            && (string) $result === 'OK';
    }
}
