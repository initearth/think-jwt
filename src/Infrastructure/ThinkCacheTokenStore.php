<?php

declare(strict_types=1);

namespace Initearth\ThinkJwt\Infrastructure;

use Initearth\ThinkJwt\Contracts\TokenStore;
use Initearth\ThinkJwt\Enums\JwtErrorCode;
use Initearth\ThinkJwt\Exception\JwtException;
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

    public function isRefreshRevoked(string $jti): bool
    {
        return $this->read($this->key('refresh', $jti));
    }

    public function revokeRefresh(string $jti, int $ttl): void
    {
        $this->write($this->key('refresh', $jti), $ttl);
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
