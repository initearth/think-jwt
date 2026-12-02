<?php

declare(strict_types=1);

namespace Initearth\ThinkJwt\Adapter\Think;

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
use Initearth\ThinkJwt\Enums\JwtErrorCode;
use Initearth\ThinkJwt\Enums\TokenMode;
use Initearth\ThinkJwt\Infrastructure\AtomicClaim\AtomicClaimDriverFactory;
use Initearth\ThinkJwt\Infrastructure\RandomIdGenerator;
use Initearth\ThinkJwt\Infrastructure\SystemClock;
use Initearth\ThinkJwt\Infrastructure\ThinkCacheTokenStore;
use Initearth\ThinkResponse\Support\EnumRegistry;
use RuntimeException;
use think\App;
use think\Cache;
use think\Config;
use think\Request;
use think\Service as ThinkService;

final class Service extends ThinkService
{
    public function register(): void
    {
        EnumRegistry::register(JwtErrorCode::class);

        $this->app->bind(JwtConfig::class, static function (App $app): JwtConfig {
            $config = $app->make('config');
            if (!$config instanceof Config) {
                throw new RuntimeException('ThinkPHP config service is unavailable.');
            }

            /** @var array<string, mixed> $rawConfig */
            $rawConfig = (array) $config->get('jwt', []);

            return JwtConfig::fromArray($rawConfig);
        });

        $this->app->bind(Clock::class, SystemClock::class);
        $this->app->bind(IdGenerator::class, RandomIdGenerator::class);
        $this->app->bind(AtomicClaimDriver::class, static function (App $app): AtomicClaimDriver {
            return (new AtomicClaimDriverFactory())->create(
                self::jwtConfig($app)->atomicClaimDriver,
                self::cache($app),
                self::clock($app),
            );
        });
        $this->app->bind(ThinkCacheTokenStore::class, static function (App $app): ThinkCacheTokenStore {
            $driver = $app->make(AtomicClaimDriver::class);
            if (!$driver instanceof AtomicClaimDriver) {
                throw new RuntimeException('Unable to resolve atomic claim driver.');
            }

            return new ThinkCacheTokenStore(self::cache($app), $driver);
        });
        $this->app->bind(
            AccessRevocationStore::class,
            static fn (App $app): AccessRevocationStore => self::tokenStore($app),
        );
        $this->app->bind(
            RefreshReplayGuard::class,
            static fn (App $app): RefreshReplayGuard => self::tokenStore($app),
        );
        $this->app->bind(
            SessionRevocationStore::class,
            static fn (App $app): SessionRevocationStore => self::tokenStore($app),
        );
        $this->app->bind(TokenScheme::class, static function (App $app): TokenScheme {
            $config = self::jwtConfig($app);
            $clock = self::clock($app);
            $ids = $app->make(IdGenerator::class);
            $decoder = self::decoder($app);
            if (!$ids instanceof IdGenerator) {
                throw new RuntimeException('Unable to resolve JWT id generator.');
            }

            return match ($config->mode) {
                TokenMode::AccessOnly    => new AccessOnlyScheme($config, $clock, $ids, $decoder),
                TokenMode::AccessRefresh => new AccessRefreshScheme($config, $clock, $ids, $decoder),
            };
        });

        $this->app->bind(HeaderInspector::class, HeaderInspector::class);
        $this->app->bind(TokenDecoder::class, TokenDecoder::class);
        $this->app->bind(TokenManager::class, \Initearth\ThinkJwt\Domain\TokenManager::class);
        $this->app->bind(TokenExtractor::class, static fn (App $app): TokenExtractor => self::tokenExtractor($app));
        $this->app->bind(JwtService::class, JwtService::class);
        $this->app->bind(Authenticate::class, static function (App $app): Authenticate {
            $service = $app->make(JwtService::class);
            $extractor = $app->make(TokenExtractor::class);
            if (!$service instanceof JwtService || !$extractor instanceof TokenExtractor) {
                throw new RuntimeException('Unable to resolve JWT middleware dependencies.');
            }

            return new Authenticate($service, $extractor);
        });
        $this->app->bind(ResultRenderer::class, ResultRenderer::class);
    }

    private static function tokenStore(App $app): ThinkCacheTokenStore
    {
        $store = $app->make(ThinkCacheTokenStore::class);
        if (!$store instanceof ThinkCacheTokenStore) {
            throw new RuntimeException('Unable to resolve JWT token store.');
        }

        return $store;
    }

    private static function jwtConfig(App $app): JwtConfig
    {
        $config = $app->make(JwtConfig::class);
        if (!$config instanceof JwtConfig) {
            throw new RuntimeException('Unable to resolve JWT configuration.');
        }

        return $config;
    }

    private static function clock(App $app): Clock
    {
        $clock = $app->make(Clock::class);
        if (!$clock instanceof Clock) {
            throw new RuntimeException('Unable to resolve JWT clock.');
        }

        return $clock;
    }

    private static function decoder(App $app): TokenDecoder
    {
        $decoder = $app->make(TokenDecoder::class);
        if (!$decoder instanceof TokenDecoder) {
            throw new RuntimeException('Unable to resolve JWT decoder.');
        }

        return $decoder;
    }

    private static function cache(App $app): Cache
    {
        $cache = $app->make('cache');
        if (!$cache instanceof Cache) {
            throw new RuntimeException('ThinkPHP cache service is unavailable.');
        }

        return $cache;
    }

    private static function tokenExtractor(App $app): TokenExtractor
    {
        $request = $app->make('request');
        if (!$request instanceof Request) {
            throw new RuntimeException('ThinkPHP request service is unavailable.');
        }

        return new BearerTokenExtractor($request);
    }
}
