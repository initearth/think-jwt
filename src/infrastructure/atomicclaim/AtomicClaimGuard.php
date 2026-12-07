<?php

declare(strict_types=1);

namespace Initearth\ThinkJwt\infrastructure\atomicclaim;

use Initearth\ThinkJwt\enum\JwtErrorCode;
use Initearth\ThinkJwt\exception\JwtException;
use think\Cache;

/**
 * @internal
 */
final class AtomicClaimGuard
{
    /**
     * 校验缓存后端确实暴露所需的原子原语，避免驱动配错时静默降级。
     */
    public static function assertHandlerMethod(Cache $cache, string $method): object
    {
        $handler = $cache->store()->handler();
        if (!is_callable([$handler, $method])) {
            throw JwtException::of(JwtErrorCode::CacheError);
        }

        return $handler;
    }
}
