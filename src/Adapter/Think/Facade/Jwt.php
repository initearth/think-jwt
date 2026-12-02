<?php

declare(strict_types=1);

namespace Initearth\ThinkJwt\Adapter\Think\Facade;

use Initearth\ThinkJwt\Application\JwtService;
use Initearth\ThinkJwt\Contracts\Result;
use think\Facade;

/**
 * IDE 友好的静态入口；实际实现仍由容器注入，核心代码不依赖门面。
 *
 * @method static Result issue(string $subject, array<string, JsonValue> $data = [])
 * @method static Result verify(string $token)
 * @method static Result refresh(string $token)
 * @method static Result revoke(string $token)
 */
final class Jwt extends Facade
{
    protected static function getFacadeClass(): string
    {
        return JwtService::class;
    }
}
