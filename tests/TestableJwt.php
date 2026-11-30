<?php

declare(strict_types=1);

namespace tests;

use think\Jwt;

/**
 * 用内存缓存替代框架全局 cache()，同时保留真实构造函数与配置解析逻辑。
 */
class TestableJwt extends Jwt
{
    /** @var array<string, int> 缓存键 => TTL */
    public array $blacklist = [];

    protected function cacheGet(string $key): mixed
    {
        return $this->blacklist[$key] ?? null;
    }

    protected function cachePut(string $key, mixed $value, int $ttl): void
    {
        $this->blacklist[$key] = $ttl;
    }
}
