<?php

declare(strict_types=1);

use Initearth\ThinkJwt\Adapter\Think\Service;
use Initearth\ThinkJwt\Config\JwtConfig;
use Initearth\ThinkJwt\Contracts\AtomicClaimDriver;
use Initearth\ThinkJwt\Contracts\Clock;
use Initearth\ThinkJwt\Contracts\TokenExtractor;
use Initearth\ThinkJwt\Contracts\TokenManager;
use Initearth\ThinkJwt\Enums\AtomicClaimDriverType;
use think\App;
use think\Cache;
use think\Config;

test('binds every public contract through the container', function (): void {
    (new Service($this->appWithBindings()))->register();

    expect(array_keys($this->bindings))->toContain(
        JwtConfig::class,
        Clock::class,
        TokenManager::class,
        TokenExtractor::class,
        AtomicClaimDriver::class,
    );
});

test('builds JwtConfig from a mocked think Config service', function (): void {
    (new Service($this->appWithBindings()))->register();

    $configService = $this->createMock(Config::class);
    $configService->method('get')->with('jwt', [])->willReturn($this->configArray());

    $configApp = $this->createMock(App::class);
    $configApp->method('make')->with(Config::class)->willReturn($configService);

    $binding = $this->bindings[JwtConfig::class];
    assert($binding instanceof Closure);

    $config = $binding($configApp);

    expect($config)->toBeInstanceOf(JwtConfig::class)
        ->and($config->atomicClaimDriver)->toBe(AtomicClaimDriverType::PhpRedis);
});

test('resolves the atomic claim driver from the enum without reading global state', function (): void {
    (new Service($this->appWithBindings()))->register();

    $config = JwtConfig::fromArray($this->configArray());
    $cache  = $this->createMock(Cache::class);
    $clock  = $this->createMock(Clock::class);

    $driverApp = $this->createMock(App::class);
    $driverApp->method('make')->willReturnCallback(
        static fn (string $abstract): object => match ($abstract) {
            JwtConfig::class => $config,
            Cache::class     => $cache,
            Clock::class     => $clock,
            default          => throw new LogicException('Unexpected resolution: ' . $abstract),
        },
    );

    $binding = $this->bindings[AtomicClaimDriver::class];
    assert($binding instanceof Closure);

    expect($binding($driverApp))->toBeInstanceOf(AtomicClaimDriver::class);
});
