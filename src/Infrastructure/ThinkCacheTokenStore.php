<?php

declare(strict_types=1);

namespace Initearth\ThinkJwt\Infrastructure;

use Initearth\ThinkJwt\Contracts\TokenStore;
use Initearth\ThinkJwt\Enums\JwtErrorCode;
use Initearth\ThinkJwt\Exception\JwtException;
use ReflectionMethod;
use think\Cache;
use Throwable;

final readonly class ThinkCacheTokenStore implements TokenStore
{
    private const string PREFIX = 'jwt:';

    public function __construct(private readonly bool $requireAtomicClaim = false)
    {
    }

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
            if ($this->requireAtomicClaim) {
                throw new JwtException(JwtErrorCode::CacheError);
            }

            if ($cache->has($key)) {
                return false;
            }

            if (!$cache->set($key, true, $ttl)) {
                throw new JwtException(JwtErrorCode::CacheError);
            }

            return true;
        } catch (JwtException $e) {
            throw $e;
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
            $parameters = (new ReflectionMethod($handler, 'add'))->getNumberOfParameters();
            $acquired = $parameters >= 4
                ? $handler->add($cacheKey, true, 0, $ttl)
                : $handler->add($cacheKey, true, $ttl);

            return (bool) $acquired;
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
            if (!$handler->expire($cacheKey, $ttl)) {
                if (method_exists($handler, 'del')) {
                    $handler->del($cacheKey);
                } elseif (method_exists($handler, 'delete')) {
                    $handler->delete($cacheKey);
                }

                throw new JwtException(JwtErrorCode::CacheError);
            }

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
            if (!cache($key, true, $ttl)) {
                throw new JwtException(JwtErrorCode::CacheError);
            }
        } catch (Throwable $e) {
            throw JwtException::of(JwtErrorCode::CacheError, $e);
        }
    }
}
