<?php

declare(strict_types=1);

namespace Initearth\ThinkJwt\Contracts;

interface AccessRevocationStore
{
    /**
     * @param string $jti Access token 的 jti。
     */
    public function isAccessRevoked(string $jti): bool;

    /**
     * 写入 access token 注销标记。
     *
     * @param string $jti Access token 的 jti。
     * @param int    $ttl 标记有效期，单位为秒；不大于 0 时不得写入。
     */
    public function revokeAccess(string $jti, int $ttl): void;
}
