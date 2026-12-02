<?php

declare(strict_types=1);

namespace Initearth\ThinkJwt\Contracts;

interface RefreshReplayGuard
{
    /**
     * 原子地占用 refresh token 的重放标记。
     *
     * 同一 jti 仅第一次调用返回 true；并发调用也至多一个成功。实现必须由缓存后端
     * 的原子操作保证，不得使用先读后写的降级路径。
     *
     * @param string $jti Refresh token 的 jti。
     * @param int    $ttl 标记有效期，单位为秒；不大于 0 时必须失败。
     */
    public function claimRefresh(string $jti, int $ttl): bool;
}
