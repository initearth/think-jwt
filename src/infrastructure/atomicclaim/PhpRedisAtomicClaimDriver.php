<?php

declare(strict_types=1);

namespace Initearth\ThinkJwt\infrastructure\atomicclaim;

use Initearth\ThinkJwt\contract\AtomicClaimDriver;
use Initearth\ThinkJwt\enum\JwtErrorCode;
use Initearth\ThinkJwt\exception\JwtException;
use RuntimeException;
use think\Cache;
use Throwable;

/**
 * @internal
 */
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
            $handler = AtomicClaimGuard::assertHandlerMethod($this->cache, 'set');
            $set = [$handler, 'set'];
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
