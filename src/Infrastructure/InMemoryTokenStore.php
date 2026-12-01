<?php

declare(strict_types=1);

namespace Initearth\ThinkJwt\Infrastructure;

use Initearth\ThinkJwt\Contracts\Clock;
use Initearth\ThinkJwt\Contracts\TokenStore;

final class InMemoryTokenStore implements TokenStore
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

    public function isRefreshRevoked(string $jti): bool
    {
        return $this->isActive($this->refresh, $jti);
    }

    public function revokeRefresh(string $jti, int $ttl): void
    {
        $this->mark($this->refresh, $jti, $ttl);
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
