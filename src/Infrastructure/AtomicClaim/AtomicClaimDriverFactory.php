<?php

declare(strict_types=1);

namespace Initearth\ThinkJwt\Infrastructure\AtomicClaim;

use Initearth\ThinkJwt\Contracts\AtomicClaimDriver;
use Initearth\ThinkJwt\Contracts\Clock;
use Initearth\ThinkJwt\Enums\AtomicClaimDriverType;
use Initearth\ThinkJwt\Infrastructure\SystemClock;
use think\Cache;

final readonly class AtomicClaimDriverFactory
{
    public function create(AtomicClaimDriverType $type, Cache $cache, ?Clock $clock = null): AtomicClaimDriver
    {
        return match ($type) {
            AtomicClaimDriverType::PhpRedis  => new PhpRedisAtomicClaimDriver($cache),
            AtomicClaimDriverType::Predis    => new PredisAtomicClaimDriver($cache),
            AtomicClaimDriverType::Memcached => new MemcachedAtomicClaimDriver($cache, $clock ?? new SystemClock()),
        };
    }
}
