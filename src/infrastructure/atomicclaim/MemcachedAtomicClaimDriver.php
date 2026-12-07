<?php

declare(strict_types=1);

namespace Initearth\ThinkJwt\infrastructure\atomicclaim;

use Initearth\ThinkJwt\contract\AtomicClaimDriver;
use Initearth\ThinkJwt\contract\Clock;
use Initearth\ThinkJwt\enum\JwtErrorCode;
use Initearth\ThinkJwt\exception\JwtException;
use RuntimeException;
use think\Cache;
use Throwable;

/**
 * @internal
 */
final readonly class MemcachedAtomicClaimDriver implements AtomicClaimDriver
{
    private const string MARKER = '1';
    private const int MAX_TTL = 2592000;

    public function __construct(
        private Cache $cache,
        private Clock $clock,
    ) {
    }

    public function claim(string $key, int $ttl): bool
    {
        try {
            $driver = $this->cache->store();
            $handler = AtomicClaimGuard::assertHandlerMethod($this->cache, 'add');
            $add = [$handler, 'add'];
            if (!is_callable($add)) {
                throw new RuntimeException('memcached handler does not expose add().');
            }

            // Memcached treats expirations above 30 days as absolute Unix timestamps.
            $expiration = $ttl > self::MAX_TTL ? $this->clock->now() + $ttl : $ttl;

            return $add($driver->getCacheKey($key), self::MARKER, $expiration) === true;
        } catch (JwtException $e) {
            throw $e;
        } catch (Throwable $e) {
            throw JwtException::of(JwtErrorCode::CacheError, $e);
        }
    }
}
