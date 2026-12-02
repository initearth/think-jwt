<?php

declare(strict_types=1);

namespace Initearth\ThinkJwt\Contracts;

interface SessionRevocationStore
{
    /**
     * @param string $sessionId 会话 ID。
     */
    public function isSessionRevoked(string $sessionId): bool;

    /**
     * 写入会话撤销标记。
     *
     * @param string $sessionId 会话 ID。
     * @param int    $ttl       标记有效期，单位为秒；不大于 0 时不得写入。
     */
    public function revokeSession(string $sessionId, int $ttl): void;
}
