<?php

declare(strict_types=1);

namespace Initearth\ThinkJwt\Infrastructure\AtomicClaim;

use Initearth\ThinkJwt\Contracts\AtomicClaimDriver;
use Initearth\ThinkJwt\Contracts\Clock;
use Initearth\ThinkJwt\Enums\AtomicClaimDriverType;
use Initearth\ThinkJwt\Enums\JwtErrorCode;
use Initearth\ThinkJwt\Exception\JwtException;
use Initearth\ThinkJwt\Infrastructure\SystemClock;
use RuntimeException;
use think\Cache;

final readonly class AtomicClaimDriverFactory
{
    public function create(string $driver, Cache $cache, ?Clock $clock = null): AtomicClaimDriver
    {
        $type = AtomicClaimDriverType::tryFrom(strtolower(trim($driver)));
        if ($type === null) {
            throw JwtException::of(
                JwtErrorCode::CacheError,
                new RuntimeException(sprintf('Unsupported atomic claim driver: %s', $driver)),
            );
        }

        return match ($type) {
            AtomicClaimDriverType::PhpRedis  => new PhpRedisAtomicClaimDriver($cache),
            AtomicClaimDriverType::Predis    => new PredisAtomicClaimDriver($cache),
            AtomicClaimDriverType::Memcached => new MemcachedAtomicClaimDriver($cache, $clock ?? new SystemClock()),
        };
    }
}
