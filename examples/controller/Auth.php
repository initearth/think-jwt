<?php

declare(strict_types=1);

namespace app\controller;

use Initearth\ThinkResponse\Facade\Response;
use Initearth\ThinkResponse\Support\ResponseCode;
use think\facade\Jwt;
use think\Response as ThinkResponse;

/**
 * 令牌签发 / 校验 / 刷新 / 注销 示例
 *
 * Check / Refresh / Logout 已返回 think-response 标准结构，
 * 这里用 Response::json() 原样输出，避免二次包装；code 同时作为响应 HTTP 状态码。
 */
class Auth
{
    /**
     * 签发令牌
     */
    public function create(): ThinkResponse
    {
        $token = Jwt::getToken([
            'user_id'  => 12,
            'username' => 'initearth',
        ]);

        return Response::success(['token' => $token], '签发成功');
    }

    /**
     * 校验令牌
     */
    public function check(): ThinkResponse
    {
        $result = Jwt::Check(Jwt::getClientToken());

        return Response::json($result, ResponseCode::httpStatus($result['code']));
    }

    /**
     * 刷新令牌
     */
    public function refresh(): ThinkResponse
    {
        $result = Jwt::Refresh(Jwt::getClientToken());

        return Response::json($result, ResponseCode::httpStatus($result['code']));
    }

    /**
     * 注销令牌
     */
    public function logout(): ThinkResponse
    {
        $result = Jwt::Logout(Jwt::getClientToken());

        return Response::json($result, ResponseCode::httpStatus($result['code']));
    }
}
