<?php

declare(strict_types=1);

namespace app\middleware;

use Closure;
use Initearth\ThinkJwt\adapter\think\middleware\Authenticate;
use think\Request;

/**
 * 自定义别名示例。
 *
 * 也可以直接在 app/middleware.php 注册：
 *
 *   \Initearth\ThinkJwt\adapter\think\middleware\Authenticate::class
 */
final class JwtAuth
{
    public function __construct(private Authenticate $authenticate)
    {
    }

    public function handle(Request $request, Closure $next): object
    {
        return $this->authenticate->handle($request, $next);
    }
}
