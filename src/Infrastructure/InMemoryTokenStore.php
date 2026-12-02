<?php

declare(strict_types=1);

namespace Initearth\ThinkJwt\Infrastructure;

use Initearth\ThinkJwt\Contracts\AccessRevocationStore;
use Initearth\ThinkJwt\Contracts\Clock;
use Initearth\ThinkJwt\Contracts\RefreshReplayGuard;
use Initearth\ThinkJwt\Contracts\SessionRevocationStore;

/**
 * 仅用于测试与单进程 CLI 的进程内存储。
 *
 * 该实现持有可变数组，禁止在 Think-Swoole 常驻内存容器中注册为单例；
 * 生产环境请始终使用 ThinkCacheTokenStore。
 */
final class InMemoryTokenStore implements AccessRevocationStore, RefreshReplayGuard, SessionRevocationStore
{
    /** @var array<string, int> */
    private array $access = [];

    /** @var array<string, int> */
    private array $refresh = [];

    /** @var array<string, int> */
    private array $session = [];

    public function __construct(private Clock $clock)
    {
    }

    public function isAccessRevoked(string $jti): bool
    {
        return $this->isActive($this->access, $jti);
    }

    public function revokeAccess(string $jti, int $ttl): void
    {
        $this->mark($this->access, $jti, $ttl);
    }

    public function claimRefresh(string $jti, int $ttl): bool
    {
        if ($ttl <= 0 || $this->isActive($this->refresh, $jti)) {
            return false;
        }

        $this->mark($this->refresh, $jti, $ttl);

        return true;
    }

    public function isSessionRevoked(string $sessionId): bool
    {
        return $this->isActive($this->session, $sessionId);
    }

    public function revokeSession(string $sessionId, int $ttl): void
    {
        $this->mark($this->session, $sessionId, $ttl);
    }

    /**
     * @param array<string, int> $store
     */
    private function isActive(array &$store, string $key): bool
    {
        $expiresAt = $store[$key] ?? 0;
        if ($expiresAt <= $this->clock->now()) {
            unset($store[$key]);

            return false;
        }

        return true;
    }

    /**
     * @param array<string, int> $store
     */
    private function mark(array &$store, string $key, int $ttl): void
    {
        if ($ttl <= 0) {
            return;
        }

        $store[$key] = $this->clock->now() + $ttl;
    }
}
