<?php

declare(strict_types=1);

namespace think\facade;

use think\Facade;

/**
 * ThinkPHP 8.0+ Jwt 验证
 * @see \think\Jwt
 * @package think\facade\Jwt
 * @mixin \think\Jwt
 * @method static string getToken(array $data = []) 签发令牌
 * @method static array Check(string $token = '') 验证令牌有效性，返回标准响应结构
 * @method static array Refresh(string $token = '') 刷新令牌，返回标准响应结构
 * @method static array Logout(string $token = '') 注销令牌，返回标准响应结构
 * @method static mixed Parse(string $token = '', int $type = 0) 解析令牌，type=0 返回 data，type=1 返回完整载荷
 * @method static string getRequestHeaders() 从 $_SERVER 提取 Bearer 令牌
 * @method static string getRequestToken(\think\Request $request) 从 Request 提取 Bearer 令牌
 * @method static string getClientToken() 从请求中提取 Bearer 令牌
 */
class Jwt extends Facade
{
    protected static function getFacadeClass()
    {
        return \think\Jwt::class;
    }
}
