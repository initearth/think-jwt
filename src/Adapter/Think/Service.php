<?php

declare(strict_types=1);

namespace Initearth\ThinkJwt\Adapter\Think;

use Initearth\ThinkJwt\Adapter\Think\Middleware\Authenticate;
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
use Initearth\ThinkJwt\Enums\JwtErrorCode;
use Initearth\ThinkJwt\Infrastructure\RandomIdGenerator;
use Initearth\ThinkJwt\Infrastructure\SystemClock;
use Initearth\ThinkJwt\Infrastructure\ThinkCacheTokenStore;
use Initearth\ThinkResponse\Contracts\Formatter as FormatterContract;
use Initearth\ThinkResponse\Response as ThinkResponseResponse;
use Initearth\ThinkResponse\Support\Formatter;
use Initearth\ThinkResponse\Value\ResponseConfig;
use RuntimeException;
use think\App;
use think\Config;
use think\Request;
use think\Service as ThinkService;

final class Service extends ThinkService
{
    public function register(): void
    {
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
        $this->app->bind(TokenStore::class, static function (App $app): TokenStore {
            $config = $app->make('config');
            if (!$config instanceof Config) {
                throw new RuntimeException('ThinkPHP config service is unavailable.');
            }

            /** @var array<string, mixed> $rawConfig */
            $rawConfig = (array) $config->get('jwt', []);
            $strict = filter_var(
                $rawConfig['require_atomic_token_store'] ?? false,
                FILTER_VALIDATE_BOOL,
            );

            return new ThinkCacheTokenStore($strict === true);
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

    public function boot(): void
    {
        $config = $this->app->make('config');
        if (!$config instanceof Config) {
            return;
        }

        /** @var array<string, mixed> $response */
        $response = (array) $config->get('response', []);
        $configured = $response['enum'] ?? null;
        $enums = is_array($configured)
            ? array_values($configured)
            : ($configured === null || $configured === '' ? [] : [$configured]);

        if (!in_array(JwtErrorCode::class, $enums, true)) {
            $enums[] = JwtErrorCode::class;
        }

        $response['enum'] = $enums;
        $config->set($response, 'response');

        $this->app->bind(FormatterContract::class, static fn (): FormatterContract => new Formatter(ResponseConfig::fromArray($response)));
        $this->app->bind(ThinkResponseResponse::class, static function (App $app): ThinkResponseResponse {
            $formatter = $app->make(FormatterContract::class);
            if (!$formatter instanceof FormatterContract) {
                throw new RuntimeException('Unable to resolve the response formatter.');
            }

            return new ThinkResponseResponse($formatter);
        });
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
