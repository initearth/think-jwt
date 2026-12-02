<?php

declare(strict_types=1);

namespace Initearth\ThinkJwt\Infrastructure\AtomicClaim;

use Initearth\ThinkJwt\Contracts\AtomicClaimDriver;
use Initearth\ThinkJwt\Enums\JwtErrorCode;
use Initearth\ThinkJwt\Exception\JwtException;
use RuntimeException;
use think\Cache;
use Throwable;

final readonly class PhpRedisAtomicClaimDriver implements AtomicClaimDriver
{
    private const string MARKER = '1';

    public function __construct(private Cache $cache)
    {
    }

    public function claim(string $key, int $ttl): bool
    {
        try {
            $driver = $this->cache->store();
            $set = [$driver->handler(), 'set'];
            if (!is_callable($set)) {
                throw new RuntimeException('phpredis handler does not expose set().');
            }

            $result = $set($driver->getCacheKey($key), self::MARKER, ['NX', 'EX' => $ttl]);

            return (is_bool($result) || is_string($result) || is_object($result))
                && AtomicClaimResult::accepted($result);
        } catch (JwtException $e) {
            throw $e;
        } catch (Throwable $e) {
            throw JwtException::of(JwtErrorCode::CacheError, $e);
        }
    }
}
