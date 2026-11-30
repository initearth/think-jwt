<?php

declare(strict_types=1);

namespace app\middleware;

use Initearth\ThinkResponse\Facade\Response;
use Initearth\ThinkResponse\Support\ResponseCode;
use think\Enums\JwtErrorCode;
use think\Exception\JwtException;
use think\exception\HttpResponseException;
use think\facade\Jwt;
use think\Request;
use think\Response as ThinkResponse;

/**
 * 令牌鉴权中间件示例
 *
 * 注册方式（app/middleware.php 或路由分组）：
 *
 *   \app\middleware\JwtAuth::class
 */
class JwtAuth
{
    /**
     * @param Request  $request
     * @param \Closure $next
     * @return ThinkResponse
     */
    public function handle(Request $request, \Closure $next): ThinkResponse
    {
        $token = Jwt::getRequestToken($request);
        if ($token === '') {
            throw new JwtException(JwtErrorCode::TokenMissing);
        }

        $result = Jwt::Check($token);
        if ($result['status'] !== 'success') {
            // 统一结构：code 为 6 位业务码，HTTP 状态码取其前三位
            throw new HttpResponseException(
                Response::json($result, ResponseCode::httpStatus($result['code']))
            );
        }

        // 将业务数据挂载到请求对象，供后续控制器使用
        $request->user = $result['data'];

        return $next($request);
    }
}
