<?php

declare(strict_types=1);

namespace Initearth\ThinkJwt\Contracts;

interface TokenStore
{
    public function isAccessRevoked(string $jti): bool;

    public function revokeAccess(string $jti, int $ttl): void;

    public function tryRevokeRefresh(string $jti, int $ttl): bool;

    public function isSessionRevoked(string $sessionId): bool;

    public function revokeSession(string $sessionId, int $ttl): void;
}
