<?php

declare(strict_types=1);

namespace Initearth\ThinkJwt\Infrastructure;

use Initearth\ThinkJwt\Contracts\TokenStore;
use Initearth\ThinkJwt\Enums\JwtErrorCode;
use Initearth\ThinkJwt\Exception\JwtException;
use think\Cache;
use Throwable;

final readonly class ThinkCacheTokenStore implements TokenStore
{
    private const string PREFIX = 'jwt:';

    public function isAccessRevoked(string $jti): bool
    {
        return $this->read($this->key('access', $jti));
    }

    public function revokeAccess(string $jti, int $ttl): void
    {
        $this->write($this->key('access', $jti), $ttl);
    }

    public function tryRevokeRefresh(string $jti, int $ttl): bool
    {
        if ($ttl <= 0) {
            return false;
        }

        $key = $this->key('refresh', $jti);

        try {
            $cache = cache();
            if (!$cache instanceof Cache) {
                throw new JwtException(JwtErrorCode::CacheError);
            }

            $driver = $cache->store();
            $handler = (object) $driver->handler();
            $claimed = $this->tryAtomicClaim($handler, $driver->getCacheKey($key), $ttl);
            if ($claimed !== null) {
                return $claimed;
            }

            if ($cache->has($key)) {
                return false;
            }

            if (!$cache->set($key, true, $ttl)) {
                throw new JwtException(JwtErrorCode::CacheError);
            }

            return true;
        } catch (Throwable $e) {
            throw JwtException::of(JwtErrorCode::CacheError, $e);
        }
    }

    public function isSessionRevoked(string $sessionId): bool
    {
        return $this->read($this->key('session', $sessionId));
    }

    public function revokeSession(string $sessionId, int $ttl): void
    {
        $this->write($this->key('session', $sessionId), $ttl);
    }

    private function tryAtomicClaim(object $handler, string $cacheKey, int $ttl): ?bool
    {
        if (method_exists($handler, 'add')) {
            return (bool) $handler->add($cacheKey, true, $ttl);
        }

        if (method_exists($handler, 'set')) {
            $result = $handler->set($cacheKey, true, ['NX', 'EX' => $ttl]);

            return $result === true || $result === 'OK';
        }

        $setter = [$handler, 'set'];
        if (is_callable($setter)) {
            $result = call_user_func($setter, $cacheKey, true, ['NX', 'EX' => $ttl]);

            return $result === true || $result === 'OK';
        }

        if (method_exists($handler, 'setnx') && method_exists($handler, 'expire')) {
            if (!$handler->setnx($cacheKey, true)) {
                return false;
            }
            $handler->expire($cacheKey, $ttl);

            return true;
        }

        return null;
    }

    private function key(string $type, string $id): string
    {
        return self::PREFIX . $type . ':' . $id;
    }

    private function read(string $key): bool
    {
        try {
            return (bool) cache($key);
        } catch (Throwable $e) {
            throw JwtException::of(JwtErrorCode::CacheError, $e);
        }
    }

    private function write(string $key, int $ttl): void
    {
        if ($ttl <= 0) {
            return;
        }

        try {
            cache($key, true, $ttl);
        } catch (Throwable $e) {
            throw JwtException::of(JwtErrorCode::CacheError, $e);
        }
    }
}
