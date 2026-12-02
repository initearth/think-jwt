<?php

declare(strict_types=1);

namespace Initearth\ThinkJwt\Contracts;

interface AtomicClaimDriver
{
    /**
     * 原子地占用一个缓存标记。
     *
     * 实现必须使用缓存后端的原子指令，并返回是否由当前调用成功占用。
     *
     * @param string $key 逻辑缓存键；实现负责解析 ThinkPHP 缓存前缀后的物理键。
     * @param int    $ttl 有效期，单位为秒。
     */
    public function claim(string $key, int $ttl): bool;
}
