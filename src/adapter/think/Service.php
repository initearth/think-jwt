<?php

declare(strict_types=1);

namespace Initearth\ThinkJwt\adapter\think;

use Initearth\ThinkJwt\adapter\think\command\JwtSecretGenerate;
use Initearth\ThinkJwt\adapter\think\middleware\Authenticate;
use Initearth\ThinkJwt\adapter\thinkresponse\ResultRenderer;
use Initearth\ThinkJwt\application\JwtService;
use Initearth\ThinkJwt\config\JwtConfig;
use Initearth\ThinkJwt\contract\AccessRevocationStore;
use Initearth\ThinkJwt\contract\AtomicClaimDriver;
use Initearth\ThinkJwt\contract\Clock;
use Initearth\ThinkJwt\contract\IdGenerator;
use Initearth\ThinkJwt\contract\RefreshReplayGuard;
use Initearth\ThinkJwt\contract\SessionRevocationStore;
use Initearth\ThinkJwt\contract\TokenExtractor;
use Initearth\ThinkJwt\contract\TokenManager;
use Initearth\ThinkJwt\domain\HeaderInspector;
use Initearth\ThinkJwt\domain\scheme\AccessOnlyScheme;
use Initearth\ThinkJwt\domain\scheme\AccessRefreshScheme;
use Initearth\ThinkJwt\domain\scheme\TokenScheme;
use Initearth\ThinkJwt\domain\TokenDecoder;
use Initearth\ThinkJwt\enum\TokenMode;
use Initearth\ThinkJwt\infrastructure\atomicclaim\AtomicClaimDriverFactory;
use Initearth\ThinkJwt\infrastructure\RandomIdGenerator;
use Initearth\ThinkJwt\infrastructure\SystemClock;
use Initearth\ThinkJwt\infrastructure\ThinkCacheTokenStore;
use RuntimeException;
use think\App;
use think\Cache;
use think\Config;
use think\Service as ThinkService;

/**
 * ThinkPHP 8.1 扩展注册入口（由 extra.think.services 自动发现）。
 *
 * register() 完成容器绑定与命令注册；boot() 不承载初始化逻辑。
 */
final class Service extends ThinkService
{
    public function register(): void
    {
        $app = $this->app;

        $app->bind(JwtConfig::class, static function (App $app): JwtConfig {
            $config = self::resolve($app, Config::class);

            /** @var array<string, JsonValue> $defaults */
            $defaults = require dirname(__DIR__, 3) . '/config/config.php';
            /** @var array<string, JsonValue> $rawConfig */
            $rawConfig = (array) $config->get('jwt', []);

            // 包内默认配置兜底；用户未发布 config/jwt.php 时仍可运行。
            return JwtConfig::fromArray(array_replace($defaults, $rawConfig));
        });

        $app->bind(Clock::class, SystemClock::class);
        $app->bind(IdGenerator::class, RandomIdGenerator::class);

        $app->bind(AtomicClaimDriver::class, static function (App $app): AtomicClaimDriver {
            return (new AtomicClaimDriverFactory())->create(
                self::resolve($app, JwtConfig::class)->atomicClaimDriver,
                self::resolve($app, Cache::class),
                self::resolve($app, Clock::class),
            );
        });

        $app->bind(ThinkCacheTokenStore::class, static function (App $app): ThinkCacheTokenStore {
            return new ThinkCacheTokenStore(
                self::resolve($app, Cache::class),
                self::resolve($app, AtomicClaimDriver::class),
            );
        });

        $app->bind(
            AccessRevocationStore::class,
            static fn (App $app): AccessRevocationStore => self::resolve($app, ThinkCacheTokenStore::class),
        );
        $app->bind(
            RefreshReplayGuard::class,
            static fn (App $app): RefreshReplayGuard => self::resolve($app, ThinkCacheTokenStore::class),
        );
        $app->bind(
            SessionRevocationStore::class,
            static fn (App $app): SessionRevocationStore => self::resolve($app, ThinkCacheTokenStore::class),
        );

        $app->bind(TokenScheme::class, static function (App $app): TokenScheme {
            $config  = self::resolve($app, JwtConfig::class);
            $decoder = self::resolve($app, TokenDecoder::class);
            $ids     = self::resolve($app, IdGenerator::class);
            $clock   = self::resolve($app, Clock::class);

            return match ($config->mode) {
                TokenMode::AccessOnly    => new AccessOnlyScheme($config, $clock, $ids, $decoder),
                TokenMode::AccessRefresh => new AccessRefreshScheme($config, $clock, $ids, $decoder),
            };
        });

        $app->bind(HeaderInspector::class, HeaderInspector::class);
        $app->bind(TokenDecoder::class, TokenDecoder::class);
        $app->bind(TokenManager::class, \Initearth\ThinkJwt\domain\TokenManager::class);
        $app->bind(TokenExtractor::class, BearerTokenExtractor::class);
        $app->bind(JwtService::class, JwtService::class);
        $app->bind(Authenticate::class, Authenticate::class);
        $app->bind(ResultRenderer::class, ResultRenderer::class);

        $this->commands([JwtSecretGenerate::class]);
    }

    /**
     * @template T of object
     *
     * @param class-string<T> $abstract
     *
     * @return T
     */
    private static function resolve(App $app, string $abstract): object
    {
        $service = $app->make($abstract);
        if (!$service instanceof $abstract) {
            throw new RuntimeException(sprintf('Unable to resolve %s from the container.', $abstract));
        }

        return $service;
    }
}
