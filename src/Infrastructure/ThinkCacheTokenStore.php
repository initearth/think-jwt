<?php

declare(strict_types=1);

namespace Initearth\ThinkJwt\Infrastructure;

use Initearth\ThinkJwt\Contracts\AccessRevocationStore;
use Initearth\ThinkJwt\Contracts\AtomicClaimDriver;
use Initearth\ThinkJwt\Contracts\RefreshReplayGuard;
use Initearth\ThinkJwt\Contracts\SessionRevocationStore;
use Initearth\ThinkJwt\Enums\JwtErrorCode;
use Initearth\ThinkJwt\Exception\JwtException;
use think\Cache;
use Throwable;

final readonly class ThinkCacheTokenStore implements AccessRevocationStore, RefreshReplayGuard, SessionRevocationStore
{
    private const string PREFIX = 'jwt:';

    public function __construct(
        private Cache $cache,
        private AtomicClaimDriver $driver,
    ) {
    }

    public function isAccessRevoked(string $jti): bool
    {
        return $this->read($this->key('access', $jti));
    }

    public function revokeAccess(string $jti, int $ttl): void
    {
        $this->write($this->key('access', $jti), $ttl);
    }

    public function claimRefresh(string $jti, int $ttl): bool
    {
        if ($ttl <= 0) {
            return false;
        }

        try {
            return $this->driver->claim($this->key('refresh', $jti), $ttl);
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

    private function key(string $type, string $id): string
    {
        return self::PREFIX . $type . ':' . $id;
    }

    private function read(string $key): bool
    {
        try {
            return (bool) $this->cache->get($key);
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
            if (!$this->cache->set($key, true, $ttl)) {
                throw new JwtException(JwtErrorCode::CacheError);
            }
        } catch (JwtException $e) {
            throw $e;
        } catch (Throwable $e) {
            throw JwtException::of(JwtErrorCode::CacheError, $e);
        }
    }
}
