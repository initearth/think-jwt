<?php

declare(strict_types=1);

use Initearth\ThinkJwt\adapter\think\Service;
use Initearth\ThinkJwt\config\JwtConfig;
use Initearth\ThinkJwt\contract\AtomicClaimDriver;
use Initearth\ThinkJwt\contract\Clock;
use Initearth\ThinkJwt\contract\TokenExtractor;
use Initearth\ThinkJwt\contract\TokenManager;
use Initearth\ThinkJwt\enum\AtomicClaimDriverType;
use Initearth\ThinkJwt\enum\TokenMode;
use think\App;
use think\Cache;
use think\Config;
use think\facade\Env;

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

test('falls back to bundled defaults when the config was not published', function (): void {
    Env::set('JWT_SECRET', str_repeat('s', 32));

    try {
        (new Service($this->appWithBindings()))->register();

        $configService = $this->createMock(Config::class);
        $configService->method('get')->with('jwt', [])->willReturn([]);

        $configApp = $this->createMock(App::class);
        $configApp->method('make')->with(Config::class)->willReturn($configService);

        $binding = $this->bindings[JwtConfig::class];
        assert($binding instanceof Closure);

        $config = $binding($configApp);

        expect($config->mode)->toBe(TokenMode::AccessOnly)
            ->and($config->accessTtl)->toBe(3600)
            ->and($config->refreshTtl)->toBe(604800)
            ->and($config->absoluteSessionTtl)->toBe(2592000)
            ->and($config->leeway)->toBe(30)
            ->and($config->issuer)->toBe('think-jwt')
            ->and($config->audience)->toBe('think-jwt-client');
    } finally {
        Env::set('JWT_SECRET', null);
    }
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
