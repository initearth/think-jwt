<?php

declare(strict_types=1);

namespace Initearth\ThinkJwt\Infrastructure;

use Initearth\ThinkJwt\Contracts\TokenStore;
use Initearth\ThinkJwt\Enums\JwtErrorCode;
use Initearth\ThinkJwt\Exception\JwtException;
use ReflectionMethod;
use RuntimeException;
use think\Cache;
use Throwable;

final readonly class ThinkCacheTokenStore implements TokenStore
{
    private const string PREFIX = 'jwt:';
    private const int MEMCACHE_MAX_TTL = 2592000;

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
                ? $handler->add($cacheKey, true, 0, $this->memcacheExpiry($ttl))
                : $handler->add($cacheKey, true, $ttl);

            return (bool) $acquired;
        }

        if (method_exists($handler, 'set')) {
            if (method_exists($handler, 'createCommand')) {
                $result = $handler->set($cacheKey, true, 'NX', 'EX', $ttl);

                return $this->isClaimAccepted($result);
            }

            $result = $handler->set($cacheKey, true, ['NX', 'EX' => $ttl]);

            return $this->isClaimAccepted($result);
        }

        $setter = [$handler, 'set'];
        if (is_callable($setter)) {
            $result = call_user_func($setter, $cacheKey, true, ['NX', 'EX' => $ttl]);

            return $this->isClaimAccepted($result);
        }

        if (method_exists($handler, 'setnx') && method_exists($handler, 'expire')) {
            if (!$handler->setnx($cacheKey, true)) {
                return false;
            }
            if (!$handler->expire($cacheKey, $ttl)) {
                $cleanupFailed = false;
                if (method_exists($handler, 'del')) {
                    $cleanupFailed = !$handler->del($cacheKey);
                } elseif (method_exists($handler, 'delete')) {
                    $cleanupFailed = !$handler->delete($cacheKey);
                }
                if ($cleanupFailed) {
                    throw JwtException::of(
                        JwtErrorCode::CacheError,
                        new RuntimeException('Unable to remove cache claim after expire failure.'),
                    );
                }

                throw JwtException::of(
                    JwtErrorCode::CacheError,
                    new RuntimeException('Unable to set cache claim expiry.'),
                );
            }

            return true;
        }

        return null;
    }

    private function memcacheExpiry(int $ttl): int
    {
        return $ttl > self::MEMCACHE_MAX_TTL ? time() + $ttl : $ttl;
    }

    private function isClaimAccepted(mixed $result): bool
    {
        if ($result === true || $result === 'OK') {
            return true;
        }

        return is_object($result)
            && method_exists($result, '__toString')
            && (string) $result === 'OK';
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
