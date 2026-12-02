<?php

declare(strict_types=1);

namespace Initearth\ThinkJwt\Adapter\Think;

use Initearth\ThinkJwt\Adapter\Think\Command\JwtSecretGenerate;
use Initearth\ThinkJwt\Adapter\Think\Middleware\Authenticate;
use Initearth\ThinkJwt\Adapter\ThinkResponse\ResultRenderer;
use Initearth\ThinkJwt\Application\JwtService;
use Initearth\ThinkJwt\Config\JwtConfig;
use Initearth\ThinkJwt\Contracts\AccessRevocationStore;
use Initearth\ThinkJwt\Contracts\AtomicClaimDriver;
use Initearth\ThinkJwt\Contracts\Clock;
use Initearth\ThinkJwt\Contracts\IdGenerator;
use Initearth\ThinkJwt\Contracts\RefreshReplayGuard;
use Initearth\ThinkJwt\Contracts\SessionRevocationStore;
use Initearth\ThinkJwt\Contracts\TokenExtractor;
use Initearth\ThinkJwt\Contracts\TokenManager;
use Initearth\ThinkJwt\Domain\HeaderInspector;
use Initearth\ThinkJwt\Domain\Scheme\AccessOnlyScheme;
use Initearth\ThinkJwt\Domain\Scheme\AccessRefreshScheme;
use Initearth\ThinkJwt\Domain\Scheme\TokenScheme;
use Initearth\ThinkJwt\Domain\TokenDecoder;
use Initearth\ThinkJwt\Enums\TokenMode;
use Initearth\ThinkJwt\Infrastructure\AtomicClaim\AtomicClaimDriverFactory;
use Initearth\ThinkJwt\Infrastructure\RandomIdGenerator;
use Initearth\ThinkJwt\Infrastructure\SystemClock;
use Initearth\ThinkJwt\Infrastructure\ThinkCacheTokenStore;
use RuntimeException;
use think\App;
use think\Cache;
use think\Config;
use think\Service as ThinkService;

/**
 * ThinkPHP 8.1 扩展注册入口（由 extra.think.services 自动发现）。
 *
 * register() 只做容器绑定；boot() 只做命令/事件等副作用注册。
 */
final class Service extends ThinkService
{
    public function register(): void
    {
        $app = $this->app;

        $app->bind(JwtConfig::class, static function (App $app): JwtConfig {
            $config = self::resolve($app, Config::class);

            /** @var array<string, JsonValue> $rawConfig */
            $rawConfig = (array) $config->get('jwt', []);

            return JwtConfig::fromArray($rawConfig);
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
        $app->bind(TokenManager::class, \Initearth\ThinkJwt\Domain\TokenManager::class);
        $app->bind(TokenExtractor::class, BearerTokenExtractor::class);
        $app->bind(JwtService::class, JwtService::class);
        $app->bind(Authenticate::class, Authenticate::class);
        $app->bind(ResultRenderer::class, ResultRenderer::class);
    }

    public function boot(): void
    {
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
