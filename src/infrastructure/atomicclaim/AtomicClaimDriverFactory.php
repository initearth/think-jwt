<?php

declare(strict_types=1);

namespace Initearth\ThinkJwt\infrastructure\atomicclaim;

use Initearth\ThinkJwt\contract\AtomicClaimDriver;
use Initearth\ThinkJwt\contract\Clock;
use Initearth\ThinkJwt\enum\AtomicClaimDriverType;
use Initearth\ThinkJwt\infrastructure\SystemClock;
use think\Cache;

/**
 * @internal
 */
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
