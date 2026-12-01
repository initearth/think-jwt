<?php

declare(strict_types=1);

namespace Initearth\ThinkJwt\Adapter\Think\Facade;

use Initearth\ThinkJwt\Application\JwtService;
use Initearth\ThinkJwt\Contracts\Result;
use think\Facade;

/**
 * @method static Result issue(string $subject, array<string, mixed> $data = [])
 * @method static Result verify(?string $token = null)
 * @method static Result refresh(?string $token = null)
 * @method static Result revoke(?string $token = null)
 */
final class Jwt extends Facade
{
    protected static function getFacadeClass(): string
    {
        return JwtService::class;
    }
}
