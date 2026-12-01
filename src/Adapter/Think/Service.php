<?php

declare(strict_types=1);

namespace Initearth\ThinkJwt\Adapter\Think;

use Initearth\ThinkJwt\Adapter\ThinkResponse\ResultRenderer;
use Initearth\ThinkJwt\Application\JwtService;
use Initearth\ThinkJwt\Config\JwtConfig;
use Initearth\ThinkJwt\Contracts\Clock;
use Initearth\ThinkJwt\Contracts\IdGenerator;
use Initearth\ThinkJwt\Contracts\TokenExtractor;
use Initearth\ThinkJwt\Contracts\TokenManager;
use Initearth\ThinkJwt\Contracts\TokenStore;
use Initearth\ThinkJwt\Domain\HeaderInspector;
use Initearth\ThinkJwt\Domain\TokenDecoder;
use Initearth\ThinkJwt\Infrastructure\RandomIdGenerator;
use Initearth\ThinkJwt\Infrastructure\SystemClock;
use Initearth\ThinkJwt\Infrastructure\ThinkCacheTokenStore;
use RuntimeException;
use think\App;
use think\Config;
use think\Request;
use think\Service as ThinkService;

final class Service extends ThinkService
{
    public function register(): void
    {
        $config = $this->app->make('config');
        if (!$config instanceof Config) {
            throw new RuntimeException('ThinkPHP config service is unavailable.');
        }

        /** @var array<string, mixed> $rawConfig */
        $rawConfig = (array) $config->get('jwt', []);
        $jwtConfig = JwtConfig::fromArray($rawConfig);
        $this->app->instance(JwtConfig::class, $jwtConfig);

        $this->app->bind(Clock::class, SystemClock::class);
        $this->app->bind(IdGenerator::class, RandomIdGenerator::class);
        $this->app->bind(TokenStore::class, ThinkCacheTokenStore::class);
        $this->app->bind(HeaderInspector::class, HeaderInspector::class);
        $this->app->bind(TokenDecoder::class, TokenDecoder::class);
        $this->app->bind(TokenManager::class, \Initearth\ThinkJwt\Domain\TokenManager::class);
        $this->app->bind(TokenExtractor::class, static fn (App $app): TokenExtractor => self::tokenExtractor($app));
        $this->app->bind(JwtService::class, JwtService::class);
        $this->app->bind(ResultRenderer::class, ResultRenderer::class);
    }

    public function boot(): void
    {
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
