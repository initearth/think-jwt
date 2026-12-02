<?php

declare(strict_types=1);

namespace Tests;

use Initearth\ThinkJwt\Enums\TokenMode;
use Initearth\ThinkJwt\Enums\TokenType;
use Initearth\ThinkJwt\ValueObject\Claims;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase as PHPUnitTestCase;
use think\App;

abstract class TestCase extends PHPUnitTestCase
{
    /** @var array<string, object|string|null> */
    protected array $bindings = [];

    /**
     * @param array<string, JsonValue> $overrides
     *
     * @return array<string, JsonValue>
     */
    protected function configArray(array $overrides = []): array
    {
        return array_replace([
            'token_mode'           => 'access_only',
            'active_key_id'        => 'main',
            'keys'                 => [
                'main' => [
                    'algorithm' => 'HS256',
                    'secret'    => str_repeat('s', 32),
                ],
            ],
            'access_ttl'           => 3600,
            'refresh_ttl'          => 604800,
            'absolute_session_ttl' => 2592000,
            'leeway'               => 0,
            'atomic_claim_driver'  => 'phpredis',
            'issuer'               => 'think-jwt',
            'audience'             => 'think-jwt-client',
        ], $overrides);
    }

    /**
     * 用 PHPUnit mock 模拟 ThinkPHP 容器，捕获 Service 注册的所有 bind。
     *
     * @return App&MockObject
     */
    protected function appWithBindings(): App
    {
        $app = $this->createMock(App::class);
        $app->method('bind')->willReturnCallback(
            function (string|array $abstract, object|string|null $concrete = null) use ($app): App {
                if (is_string($abstract)) {
                    $this->bindings[$abstract] = $concrete;
                }

                return $app;
            },
        );

        return $app;
    }

    protected function claims(): Claims
    {
        return new Claims(
            'user-1',
            TokenType::Access,
            TokenMode::AccessOnly,
            'jti-1',
            'sid-1',
            100,
            100,
            200,
            300,
            'think-jwt',
            'think-jwt-client',
            ['user_id' => 12],
        );
    }
}
