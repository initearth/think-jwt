<?php

declare(strict_types=1);

namespace Tests;

use Firebase\JWT\JWT;
use Initearth\ThinkEnum\Support\Contracts\DescribableEnum;
use Initearth\ThinkEnum\Support\Contracts\EnhancedEnum;
use Initearth\ThinkEnum\Support\Contracts\TranslationProvider;
use Initearth\ThinkEnum\Support\I18n\TranslationProviderRegistry;
use Initearth\ThinkResponse\Contracts\DescribedEnum;
use Initearth\ThinkResponse\Contracts\Formatter;
use Initearth\ThinkResponse\Contracts\ResponsiveException;
use Initearth\ThinkResponse\Enums\ResponseStatus;
use Initearth\ThinkResponse\Support\Formatter as ResponseFormatter;
use Initearth\ThinkResponse\Value\ResponseConfig;
use Initearth\ThinkJwt\Adapter\Think\BearerTokenExtractor;
use Initearth\ThinkJwt\Adapter\Think\Middleware\Authenticate;
use Initearth\ThinkJwt\Adapter\Think\Service as ThinkJwtService;
use Initearth\ThinkJwt\Adapter\ThinkResponse\ResponsiveJwtException;
use Initearth\ThinkJwt\Adapter\ThinkResponse\ResultRenderer;
use Initearth\ThinkJwt\Application\JwtService;
use Initearth\ThinkJwt\Config\JwtConfig;
use Initearth\ThinkJwt\Contracts\Clock;
use Initearth\ThinkJwt\Contracts\IdGenerator;
use Initearth\ThinkJwt\Contracts\Result;
use Initearth\ThinkJwt\Contracts\TokenManager as TokenManagerContract;
use Initearth\ThinkJwt\Domain\HeaderInspector;
use Initearth\ThinkJwt\Domain\TokenDecoder;
use Initearth\ThinkJwt\Domain\TokenManager;
use Initearth\ThinkJwt\Enums\JwtErrorCode;
use Initearth\ThinkJwt\Enums\TokenMode;
use Initearth\ThinkJwt\Exception\JwtException;
use Initearth\ThinkJwt\Infrastructure\InMemoryTokenStore;
use Initearth\ThinkJwt\Infrastructure\ThinkCacheTokenStore;
use Initearth\ThinkJwt\ValueObject\Claims;
use Initearth\ThinkJwt\ValueObject\TokenPair;
use PHPUnit\Framework\TestCase;
use Tests\Support\MutableClock;
use Tests\Support\SequentialIdGenerator;
use think\App;
use think\Cache;
use think\cache\Driver;
use think\Config;
use think\Container;
use think\Request;

require_once dirname(__DIR__) . '/vendor/topthink/framework/src/helper.php';

final class JwtTest extends TestCase
{
    private const string SECRET = '0123456789abcdef0123456789abcdef';
    private const string ROTATED_SECRET = 'fedcba9876543210fedcba9876543210';

    private object $containerSnapshot;

    protected function setUp(): void
    {
        parent::setUp();
        $this->containerSnapshot = Container::getInstance();
    }

    protected function tearDown(): void
    {
        Container::setInstance($this->containerSnapshot);
        parent::tearDown();
    }

    public function testErrorCodeContractIsDerivedFromCodePrefix(): void
    {
        self::assertSame(200, JwtErrorCode::Success->httpStatus());
        self::assertSame(ResponseStatus::Success, JwtErrorCode::Success->status());
        self::assertTrue(JwtErrorCode::TokenRefreshed->isSuccess());

        self::assertSame(401, JwtErrorCode::TokenExpired->httpStatus());
        self::assertSame(ResponseStatus::Error, JwtErrorCode::TokenExpired->status());
        self::assertFalse(JwtErrorCode::TokenExpired->isSuccess());

        self::assertSame(500, JwtErrorCode::CacheError->httpStatus());
        self::assertSame(ResponseStatus::Fail, JwtErrorCode::CacheError->status());
    }

    public function testAllErrorCodesKeepPrefixDerivedStatus(): void
    {
        $renderer = new ResultRenderer($this->formatter());

        foreach (JwtErrorCode::cases() as $code) {
            if ($code->code() < 400000) {
                continue;
            }

            $expected = $code->code() >= 500000 ? ResponseStatus::Fail : ResponseStatus::Error;
            self::assertSame($expected, $code->status(), $code->name);

            $payload = $renderer->toArray(Result::failure($code));
            self::assertSame(
                $expected === ResponseStatus::Fail ? 'fail' : 'error',
                $payload['status'] ?? null,
                $code->name,
            );
        }
    }

    public function testErrorCodeImplementsSharedEnumAndDescriptionContracts(): void
    {
        self::assertInstanceOf(DescribableEnum::class, JwtErrorCode::TokenExpired);
        self::assertInstanceOf(EnhancedEnum::class, JwtErrorCode::TokenExpired);
        self::assertInstanceOf(DescribedEnum::class, JwtErrorCode::TokenExpired);
        self::assertSame(JwtErrorCode::TokenExpired, JwtErrorCode::fromValue(401006));
        self::assertSame('令牌已过期', JwtErrorCode::TokenExpired->description());
        self::assertSame('令牌已过期', JwtErrorCode::TokenExpired->responseDescription());
    }

    public function testDescriptionUsesRegisteredTranslationProvider(): void
    {
        $provider = new class implements TranslationProvider {
            public function translate(string $key): ?string
            {
                return str_contains($key, '.i:401006') ? '自定义文案' : null;
            }

            public function cacheKey(): string
            {
                return 'jwt-test-provider';
            }
        };

        $descriptions = TranslationProviderRegistry::withProvider(
            $provider,
            static fn (): array => [
                JwtErrorCode::TokenExpired->description(),
                JwtErrorCode::TokenExpired->responseDescription(),
            ],
        );

        self::assertSame(['自定义文案', '自定义文案'], $descriptions);
    }

    public function testBuiltinFallbackOnlyMatchesExactEnumKey(): void
    {
        self::assertSame('令牌已过期', JwtErrorCode::TokenExpired->description());
        self::assertSame('Tokenexpired', JwtErrorCode::TokenExpired->description('api'));
    }

    public function testConfigIsBuiltFromTypedConfiguration(): void
    {
        $config = $this->config();

        self::assertSame('main', $config->keys->activeId);
        self::assertSame(900, $config->accessTtl);
        self::assertSame(604800, $config->refreshTtl);
        self::assertSame(2592000, $config->absoluteSessionTtl);
        self::assertSame(TokenMode::AccessRefresh, $config->mode);
        self::assertTrue($config->requireAtomicTokenStore);
    }

    public function testConfigRejectsShortHmacSecret(): void
    {
        $raw = $this->rawConfig();
        /** @var array<string, array<string, string>> $keys */
        $keys = $raw['keys'];
        $keys['main']['secret'] = 'too-short';
        $raw['keys'] = $keys;

        $this->expectException(JwtException::class);
        $this->expectExceptionCode(JwtErrorCode::KeyInvalid->code());

        JwtConfig::fromArray($raw);
    }

    public function testConfigRejectsInvalidTtlRelationship(): void
    {
        $raw = $this->rawConfig();
        $raw['refresh_ttl'] = $raw['access_ttl'];

        $this->expectException(JwtException::class);
        $this->expectExceptionCode(JwtErrorCode::ConfigInvalid->code());

        JwtConfig::fromArray($raw);
    }

    public function testAccessTokenModeIsAccessOnlyByDefault(): void
    {
        $raw = $this->rawConfig();
        unset($raw['token_mode']);

        $config = JwtConfig::fromArray($raw);

        self::assertSame(TokenMode::AccessOnly, $config->mode);
        self::assertTrue($config->requireAtomicTokenStore);
    }

    public function testConfigRejectsInvalidTokenMode(): void
    {
        $raw = $this->rawConfig();
        $raw['token_mode'] = 'unknown';

        $this->expectException(JwtException::class);
        $this->expectExceptionCode(JwtErrorCode::ConfigInvalid->code());

        JwtConfig::fromArray($raw);
    }

    public function testConfigRejectsInvalidRequireAtomicTokenStore(): void
    {
        $raw = $this->rawConfig();
        $raw['require_atomic_token_store'] = 'not-a-bool';

        $this->expectException(JwtException::class);
        $this->expectExceptionCode(JwtErrorCode::ConfigInvalid->code());

        JwtConfig::fromArray($raw);
    }

    public function testPublishedAndExampleConfigStayInSync(): void
    {
        $root = dirname(__DIR__);
        $published = file_get_contents($root . '/config/config.php');
        $example = file_get_contents($root . '/examples/config/jwt.php');
        self::assertIsString($published);
        self::assertIsString($example);

        $normalize = static fn (string $content): string => str_replace(["\r\n", "\r"], "\n", $content);

        self::assertSame($normalize($published), $normalize($example));
    }

    public function testIssueAndVerifyRoundTrip(): void
    {
        $manager = $this->manager();
        $pair = $manager->issue('user-1', ['user_id' => 12]);

        $context = $manager->verify($pair->accessToken);

        self::assertSame('user-1', $context->subject());
        self::assertSame(['user_id' => 12], $context->data);
        self::assertSame($pair->sessionId, $context->claims->sessionId);
    }

    public function testAccessOnlyIssuesSingleTokenAndSupportsLogout(): void
    {
        $manager = $this->accessOnlyManager();
        $pair = $manager->issue('user-1', ['user_id' => 12]);

        self::assertNull($pair->refreshToken);
        self::assertArrayNotHasKey('refresh_token', $pair->toArray());
        self::assertSame('user-1', $manager->verify($pair->accessToken)->subject());

        $manager->revoke($pair->accessToken);

        $this->expectException(JwtException::class);
        $this->expectExceptionCode(JwtErrorCode::SessionRevoked->code());

        $manager->verify($pair->accessToken);
    }

    public function testRefreshIsDisabledInAccessOnlyMode(): void
    {
        $manager = $this->accessOnlyManager();
        $pair = $manager->issue('user-1');

        $this->expectException(JwtException::class);
        $this->expectExceptionCode(JwtErrorCode::RefreshDisabled->code());

        $manager->refresh($pair->accessToken);
    }

    public function testRevokeAcceptsExpiredAccessTokenInAccessOnlyMode(): void
    {
        $clock = new MutableClock(1_700_000_000);
        $store = new InMemoryTokenStore($clock);
        $manager = $this->accessOnlyManager($clock, $store);
        $pair = $manager->issue('user-1');
        $clock->time += 931;

        $manager->revoke($pair->accessToken);
        $clock->time -= 931;

        $this->expectException(JwtException::class);
        $this->expectExceptionCode(JwtErrorCode::SessionRevoked->code());

        $manager->verify($pair->accessToken);
    }

    public function testAccessTokenCannotBeUsedAsRefreshToken(): void
    {
        $manager = $this->manager();
        $pair = $manager->issue('user-1');

        $this->expectException(JwtException::class);
        $this->expectExceptionCode(JwtErrorCode::TokenTypeInvalid->code());

        $manager->refresh($pair->accessToken);
    }

    public function testRefreshTokenCannotBeUsedToVerify(): void
    {
        $manager = $this->manager();
        $pair = $manager->issue('user-1');

        $this->expectException(JwtException::class);
        $this->expectExceptionCode(JwtErrorCode::TokenTypeInvalid->code());

        $manager->verify($this->refreshTokenOf($pair));
    }

    public function testRefreshRotatesRefreshTokenAndKeepsSession(): void
    {
        $manager = $this->manager();
        $first = $manager->issue('user-1', ['role' => 'admin']);
        $second = $manager->refresh($this->refreshTokenOf($first));

        self::assertNotSame($this->refreshTokenOf($first), $this->refreshTokenOf($second));
        self::assertSame($first->sessionId, $second->sessionId);
        self::assertSame($first->absoluteExpiresAt, $second->absoluteExpiresAt);
        self::assertSame(['role' => 'admin'], $manager->verify($second->accessToken)->data);
    }

    public function testRefreshReuseDoesNotRevokeSuccessfulSession(): void
    {
        $manager = $this->manager();
        $pair = $manager->issue('user-1');
        $replacement = $manager->refresh($this->refreshTokenOf($pair));

        try {
            $manager->refresh($this->refreshTokenOf($pair));
            self::fail('重复使用的刷新令牌必须被拒绝');
        } catch (JwtException $e) {
            self::assertSame(JwtErrorCode::RefreshTokenReused, $e->errorCode);
        }

        self::assertSame('user-1', $manager->verify($replacement->accessToken)->subject());
        self::assertSame('user-1', $manager->verify($pair->accessToken)->subject());
    }

    public function testRefreshWithinLeewayRotatesWithoutRevokingSession(): void
    {
        $issuedAt = 1_700_000_000;
        $refreshTtl = 604_800;
        $clock = new MutableClock($issuedAt);
        $manager = $this->manager($clock, null, 'think-jwt', null, 30);
        $pair = $manager->issue('user-1');

        $clock->time = $issuedAt + $refreshTtl + 10;

        $refreshed = $manager->refresh($this->refreshTokenOf($pair));

        self::assertNotSame($this->refreshTokenOf($pair), $this->refreshTokenOf($refreshed));
        self::assertSame($pair->sessionId, $refreshed->sessionId);
        self::assertSame('user-1', $manager->verify($refreshed->accessToken)->subject());

        try {
            $manager->refresh($this->refreshTokenOf($pair));
            self::fail('宽限期内的旧刷新令牌仍必须只能使用一次');
        } catch (JwtException $e) {
            self::assertSame(JwtErrorCode::RefreshTokenReused, $e->errorCode);
        }
    }

    public function testRefreshDoesNotBurnTokenWhenReplacementCannotBeIssued(): void
    {
        $clock = new MutableClock(1_700_000_000);
        $store = new InMemoryTokenStore($clock);
        $manager = $this->manager($clock, $store);
        $pair = $manager->issue('user-1');

        $failingIds = new class implements IdGenerator {
            public function generate(): string
            {
                throw new \RuntimeException('id generator unavailable');
            }
        };
        $failingManager = $this->managerForConfig($this->config(), $clock, $store, $failingIds);

        try {
            $failingManager->refresh($this->refreshTokenOf($pair));
            self::fail('签发失败时必须抛出异常');
        } catch (\RuntimeException $e) {
            self::assertSame('id generator unavailable', $e->getMessage());
        }

        $refreshed = $manager->refresh($this->refreshTokenOf($pair));

        self::assertNotSame($this->refreshTokenOf($pair), $this->refreshTokenOf($refreshed));
    }

    public function testRevokeInvalidatesAccessAndSession(): void
    {
        $manager = $this->manager();
        $pair = $manager->issue('user-1');
        $manager->revoke($pair->accessToken);

        $this->expectException(JwtException::class);
        $this->expectExceptionCode(JwtErrorCode::SessionRevoked->code());

        $manager->verify($pair->accessToken);
    }

    public function testRevokeAcceptsRefreshTokenAndRevokesSession(): void
    {
        $manager = $this->manager();
        $pair = $manager->issue('user-1');

        $manager->revoke($this->refreshTokenOf($pair));

        $this->expectException(JwtException::class);
        $this->expectExceptionCode(JwtErrorCode::SessionRevoked->code());

        $manager->verify($pair->accessToken);
    }

    public function testRevokeAcceptsExpiredRefreshToken(): void
    {
        $clock = new MutableClock(1_700_000_000);
        $store = new InMemoryTokenStore($clock);
        $manager = $this->manager($clock, $store);
        $pair = $manager->issue('user-1');
        $clock->time += 604_801;

        $manager->revoke($this->refreshTokenOf($pair));
        $clock->time -= 604_801;

        $this->expectException(JwtException::class);
        $this->expectExceptionCode(JwtErrorCode::SessionRevoked->code());

        $manager->verify($pair->accessToken);
    }

    public function testTamperedSignatureIsRejected(): void
    {
        $manager = $this->manager();
        $pair = $manager->issue('user-1');
        $parts = explode('.', $pair->accessToken);
        $parts[2] = str_rot13($parts[2]);

        $this->expectException(JwtException::class);
        $this->expectExceptionCode(JwtErrorCode::SignatureInvalid->code());

        $manager->verify(implode('.', $parts));
    }

    public function testTokenWithoutModeIsRejected(): void
    {
        $manager = $this->manager();
        $pair = $manager->issue('user-1');
        $token = $this->reencodePayload(
            $pair->accessToken,
            static function (array $payload): array {
                unset($payload['mode']);

                return $payload;
            },
        );

        $this->expectException(JwtException::class);
        $this->expectExceptionCode(JwtErrorCode::PayloadInvalid->code());

        $manager->verify($token);
    }

    public function testTokenModeMismatchIsRejected(): void
    {
        $pair = $this->manager()->issue('user-1');
        $other = $this->accessOnlyManager();

        $this->expectException(JwtException::class);
        $this->expectExceptionCode(JwtErrorCode::TokenModeInvalid->code());

        $other->verify($pair->accessToken);
    }

    public function testRefreshTokenIsRejectedInAccessOnlyMode(): void
    {
        $pair = $this->manager()->issue('user-1');
        $token = $this->reencodePayload(
            $this->refreshTokenOf($pair),
            static function (array $payload): array {
                $payload['mode'] = TokenMode::AccessOnly->value;

                return $payload;
            },
        );
        $manager = $this->accessOnlyManager();

        $this->expectException(JwtException::class);
        $this->expectExceptionCode(JwtErrorCode::RefreshDisabled->code());

        $manager->verify($token);
    }

    public function testUnknownKeyIdIsRejectedWithoutMessageMatching(): void
    {
        $manager = $this->manager();
        $token = JWT::encode(
            ['sub' => 'user-1', 'exp' => time() + 60],
            self::SECRET,
            'HS256',
            'unknown-key',
        );

        $this->expectException(JwtException::class);
        $this->expectExceptionCode(JwtErrorCode::TokenKeyIdInvalid->code());

        $manager->verify($token);
    }

    public function testAlgorithmConfusionIsRejectedByHeaderInspection(): void
    {
        $manager = $this->manager();
        $token = JWT::encode(['sub' => 'user-1', 'exp' => time() + 60], self::SECRET, 'HS256', 'main');
        $parts = explode('.', $token);
        $decoded = base64_decode(strtr($parts[0], '-_', '+/'), true);
        $header = is_string($decoded) ? json_decode($decoded, true) : null;
        if (!is_array($header)) {
            self::fail('无法解析 JWT header');
        }
        $header['alg'] = 'HS512';
        $parts[0] = rtrim(strtr(base64_encode((string) json_encode($header)), '+/', '-_'), '=');

        $this->expectException(JwtException::class);
        $this->expectExceptionCode(JwtErrorCode::TokenAlgorithmInvalid->code());

        $manager->verify(implode('.', $parts));
    }

    public function testMalformedTokenIsRejectedByHeaderInspector(): void
    {
        $this->expectException(JwtException::class);
        $this->expectExceptionCode(JwtErrorCode::InvalidToken->code());

        (new HeaderInspector())->inspect('not-a-jwt');
    }

    public function testExpiredAccessTokenIsRejected(): void
    {
        $clock = new MutableClock(1_700_000_000);
        $manager = $this->manager($clock);
        $pair = $manager->issue('user-1');
        $clock->time += 931;

        $this->expectException(JwtException::class);
        $this->expectExceptionCode(JwtErrorCode::TokenExpired->code());

        $manager->verify($pair->accessToken);
    }

    public function testIssuerMismatchIsRejected(): void
    {
        $issuerManager = $this->manager(new MutableClock(1_700_000_000), null, 'issuer-a');
        $pair = $issuerManager->issue('user-1');
        $otherManager = $this->manager(new MutableClock(1_700_000_000), null, 'issuer-b');

        $this->expectException(JwtException::class);
        $this->expectExceptionCode(JwtErrorCode::IssuerInvalid->code());

        $otherManager->verify($pair->accessToken);
    }

    public function testKeyRotationVerifiesTokensFromPreviousKey(): void
    {
        $raw = $this->rawConfig();
        /** @var array<string, array<string, string>> $keys */
        $keys = $raw['keys'];
        $keys['old'] = ['algorithm' => 'HS256', 'secret' => self::SECRET];
        $keys['new'] = ['algorithm' => 'HS256', 'secret' => self::ROTATED_SECRET];
        $raw['keys'] = $keys;
        $raw['active_key_id'] = 'old';

        $oldManager = $this->managerForConfig(JwtConfig::fromArray($raw));
        $oldPair = $oldManager->issue('user-1');

        $raw['active_key_id'] = 'new';
        $newManager = $this->managerForConfig(JwtConfig::fromArray($raw));

        self::assertSame('user-1', $newManager->verify($oldPair->accessToken)->subject());

        $newPair = $newManager->issue('user-2');

        self::assertSame('new', (new HeaderInspector())->inspect($newPair->accessToken)->keyId);
    }

    public function testServiceMapsDomainExceptionToFailureResult(): void
    {
        $result = $this->service()->verify('');

        self::assertSame(JwtErrorCode::TokenMissing, $result->code);
        self::assertSame('', $result->message);
        self::assertNull($result->data);
    }

    public function testServiceIssueReturnsTypedTokenPair(): void
    {
        $result = $this->service()->issue('user-1', ['user_id' => 12]);

        self::assertTrue($result->code->isSuccess());
        /** @var array<string, mixed> $data */
        $data = $result->data;
        self::assertArrayHasKey('access_token', $data);
        self::assertArrayHasKey('refresh_token', $data);
    }

    public function testServiceIssueOmitsRefreshTokenInAccessOnlyMode(): void
    {
        $result = (new JwtService($this->accessOnlyManager()))->issue('user-1');

        self::assertTrue($result->code->isSuccess());
        $data = $result->data;
        self::assertIsArray($data);
        self::assertArrayHasKey('access_token', $data);
        self::assertArrayNotHasKey('refresh_token', $data);
    }

    public function testServiceReportsRefreshAndRevokeCodes(): void
    {
        $manager = $this->manager();
        $service = new JwtService($manager);
        $pair = $manager->issue('user-1');

        $refreshed = $service->refresh($this->refreshTokenOf($pair));
        self::assertSame(JwtErrorCode::TokenRefreshed, $refreshed->code);
        $data = $refreshed->data;
        self::assertIsArray($data);
        self::assertArrayHasKey('access_token', $data);

        $revoked = $service->revoke($pair->accessToken);
        self::assertSame(JwtErrorCode::TokenLoggedOut, $revoked->code);
    }

    public function testServiceMapsUnexpectedThrowableToFailure(): void
    {
        $tokens = $this->createMock(TokenManagerContract::class);
        $tokens->method('verify')->willThrowException(new \RuntimeException('boom'));

        $result = (new JwtService($tokens))->verify('token');

        self::assertSame(JwtErrorCode::UnexpectedError, $result->code);
        self::assertInstanceOf(\RuntimeException::class, $result->context);
    }

    public function testRendererProducesStandardFiveFieldStructure(): void
    {
        $renderer = new ResultRenderer($this->formatter());
        $success = $this->service()->issue('user-1');
        $payload = $renderer->toArray($success);

        self::assertSame(['status', 'code', 'message', 'data', 'error'], array_keys($payload));
        self::assertSame('success', $payload['status']);
        self::assertSame(200000, $payload['code']);
        self::assertSame('操作成功', $payload['message']);
        self::assertIsArray($payload['data']);
        self::assertIsObject($payload['error']);

        $failure = $renderer->toArray($this->service()->verify(''));
        self::assertSame('error', $failure['status']);
        self::assertSame(401005, $failure['code']);
        self::assertSame('未提供令牌', $failure['message']);
        self::assertIsObject($failure['data']);
    }

    public function testRendererHonoursThinkResponseFormatterConfig(): void
    {
        $formatter = new ResponseFormatter(ResponseConfig::fromArray([
            'enum'   => JwtErrorCode::class,
            'fields' => ['message' => ['show' => true, 'alias' => 'msg']],
        ]));

        $payload = (new ResultRenderer($formatter))->toArray($this->service()->verify(''));

        self::assertArrayHasKey('msg', $payload);
        self::assertArrayNotHasKey('message', $payload);
        self::assertSame('未提供令牌', $payload['msg']);
    }

    public function testRendererRenderPreservesErrorAndFailCodes(): void
    {
        $renderer = new ResultRenderer($this->formatter());

        $error = $renderer->render($this->service()->verify(''))->getData();
        self::assertIsArray($error);
        self::assertSame('error', $error['status'] ?? null);
        self::assertSame(401005, $error['code'] ?? null);

        $fail = $renderer->render(Result::failure(JwtErrorCode::CacheError))->getData();
        self::assertIsArray($fail);
        self::assertSame('fail', $fail['status'] ?? null);
        self::assertSame(500104, $fail['code'] ?? null);
    }

    public function testResponsiveExceptionUsesBusinessCode(): void
    {
        $exception = ResponsiveJwtException::fromCode(JwtErrorCode::TokenExpired);

        self::assertInstanceOf(ResponsiveException::class, $exception);
        self::assertSame(401006, $exception->responseCode());
        self::assertNull($exception->responseMessage());
    }

    public function testBearerExtractorReadsAuthorizationHeader(): void
    {
        $request = $this->request('Bearer abc.def.ghi');

        self::assertSame('abc.def.ghi', (new BearerTokenExtractor($request))->extract());
    }

    public function testBearerExtractorFallsBackToServerHeaders(): void
    {
        $http = new Request();
        $http->withServer(['HTTP_AUTHORIZATION' => 'bearer fallback-token']);
        self::assertSame('fallback-token', (new BearerTokenExtractor($http))->extract());

        $redirect = new Request();
        $redirect->withServer(['REDIRECT_HTTP_AUTHORIZATION' => 'Bearer redirected-token']);
        self::assertSame('redirected-token', (new BearerTokenExtractor($redirect))->extract());
    }

    public function testBearerExtractorRejectsNonBearerScheme(): void
    {
        $request = $this->request('Basic abc.def.ghi');

        self::assertSame('', (new BearerTokenExtractor($request))->extract());
    }

    public function testMiddlewareInjectsAuthenticatedData(): void
    {
        $manager = $this->manager();
        $service = new JwtService($manager);
        $pair = $manager->issue('user-1', ['user_id' => 12]);
        $request = $this->request('Bearer ' . $pair->accessToken);

        $result = (new Authenticate($service, new BearerTokenExtractor($request)))->handle(
            $request,
            static fn (Request $nextRequest): Request => $nextRequest,
        );

        self::assertSame($request, $result);
        self::assertSame(['user_id' => 12], $request->__get('auth'));

        $claims = $request->__get('jwtClaims');
        self::assertInstanceOf(Claims::class, $claims);
        self::assertSame($pair->sessionId, $claims->sessionId);
    }

    public function testMiddlewareRejectsMissingToken(): void
    {
        $request = $this->request();

        $this->expectException(ResponsiveJwtException::class);
        $this->expectExceptionCode(JwtErrorCode::TokenMissing->code());

        (new Authenticate($this->service(), new BearerTokenExtractor($request)))->handle(
            $request,
            static fn (Request $nextRequest): Request => $nextRequest,
        );
    }

    public function testInMemoryStoreHonoursTtl(): void
    {
        $clock = new MutableClock(1_700_000_000);
        $store = new InMemoryTokenStore($clock);
        $store->revokeAccess('jti-1', 10);

        self::assertTrue($store->isAccessRevoked('jti-1'));

        $clock->time += 11;

        self::assertFalse($store->isAccessRevoked('jti-1'));
    }

    public function testInMemoryStoreTryRevokeRefreshIsAtomic(): void
    {
        $clock = new MutableClock(1_700_000_000);
        $store = new InMemoryTokenStore($clock);

        self::assertTrue($store->tryRevokeRefresh('jti-1', 10));
        self::assertFalse($store->tryRevokeRefresh('jti-1', 10));

        $clock->time += 11;

        self::assertTrue($store->tryRevokeRefresh('jti-1', 10));
        self::assertFalse($store->tryRevokeRefresh('jti-1', 0));
    }

    public function testThinkCacheStoreClaimsRefreshWithPrefixedKey(): void
    {
        $handler = new class {
            /** @var list<array{key:string, options:array<string, mixed>}> */
            public array $calls = [];

            public bool $acquired = true;

            /**
             * @param array<string, mixed> $options
             */
            public function set(string $key, mixed $value, array $options = []): bool
            {
                $this->calls[] = ['key' => $key, 'options' => $options];

                return $this->acquired;
            }
        };

        $driver = $this->createMock(Driver::class);
        $driver->method('getCacheKey')->willReturnCallback(
            static fn (string $key): string => 'app:' . $key,
        );
        $driver->method('handler')->willReturn($handler);

        $cache = $this->createMock(Cache::class);
        $cache->method('store')->willReturn($driver);

        $this->withThinkCache($cache, static function () use ($handler): void {
            $store = new ThinkCacheTokenStore();

            self::assertTrue($store->tryRevokeRefresh('jti-2', 12));
            self::assertCount(1, $handler->calls);
            self::assertSame('app:jwt:refresh:jti-2', $handler->calls[0]['key']);
            self::assertSame(['NX', 'EX' => 12], $handler->calls[0]['options']);

            $handler->acquired = false;
            self::assertFalse($store->tryRevokeRefresh('jti-2', 12));
        });
    }

    public function testThinkCacheStoreUsesAtomicAddWhenAvailable(): void
    {
        $handler = new class {
            public string $key = '';
            public int $ttl = 0;

            public function add(string $key, mixed $value, int $ttl): bool
            {
                $this->key = $key;
                $this->ttl = $ttl;

                return true;
            }
        };

        $driver = $this->createMock(Driver::class);
        $driver->method('getCacheKey')->willReturnCallback(
            static fn (string $key): string => 'app:' . $key,
        );
        $driver->method('handler')->willReturn($handler);

        $cache = $this->createMock(Cache::class);
        $cache->method('store')->willReturn($driver);

        $this->withThinkCache($cache, static function () use ($handler): void {
            $store = new ThinkCacheTokenStore();

            self::assertTrue($store->tryRevokeRefresh('jti-3', 7));
            self::assertSame('app:jwt:refresh:jti-3', $handler->key);
            self::assertSame(7, $handler->ttl);
        });
    }

    public function testThinkCacheStorePassesTtlAsExpiryForMemcacheAdd(): void
    {
        $handler = new class {
            public string $key = '';
            public int $flags = -1;
            public int $ttl = 0;

            public function add(string $key, mixed $value, int $flags, int $ttl): bool
            {
                $this->key = $key;
                $this->flags = $flags;
                $this->ttl = $ttl;

                return true;
            }
        };

        $driver = $this->createMock(Driver::class);
        $driver->method('getCacheKey')->willReturnCallback(
            static fn (string $key): string => 'app:' . $key,
        );
        $driver->method('handler')->willReturn($handler);

        $cache = $this->createMock(Cache::class);
        $cache->method('store')->willReturn($driver);

        $this->withThinkCache($cache, static function () use ($handler): void {
            $store = new ThinkCacheTokenStore();

            self::assertTrue($store->tryRevokeRefresh('jti-6', 11));
            self::assertSame('app:jwt:refresh:jti-6', $handler->key);
            self::assertSame(0, $handler->flags);
            self::assertSame(11, $handler->ttl);
        });
    }

    public function testThinkCacheStoreRemovesClaimWhenExpireFails(): void
    {
        $handler = new class {
            public string $deleted = '';

            public function setnx(string $key, mixed $value): bool
            {
                return true;
            }

            public function expire(string $key, int $ttl): bool
            {
                return false;
            }

            public function del(string $key): bool
            {
                $this->deleted = $key;

                return true;
            }
        };

        $driver = $this->createMock(Driver::class);
        $driver->method('getCacheKey')->willReturnCallback(
            static fn (string $key): string => 'app:' . $key,
        );
        $driver->method('handler')->willReturn($handler);

        $cache = $this->createMock(Cache::class);
        $cache->method('store')->willReturn($driver);

        $this->withThinkCache($cache, static function () use ($handler): void {
            $store = new ThinkCacheTokenStore();

            try {
                $store->tryRevokeRefresh('jti-7', 13);
                self::fail('expire 失败时必须抛 CacheError');
            } catch (JwtException $e) {
                self::assertSame(JwtErrorCode::CacheError, $e->errorCode);
            }

            self::assertSame('app:jwt:refresh:jti-7', $handler->deleted);
        });
    }

    public function testThinkCacheStoreFallsBackToLogicalCacheKey(): void
    {
        /** @var array<string, bool> $values */
        $values = [];
        /** @var list<string> $seen */
        $seen = [];

        $driver = $this->createMock(Driver::class);
        $driver->method('getCacheKey')->willReturnCallback(
            static fn (string $key): string => 'app:' . $key,
        );
        $driver->method('handler')->willReturn(new \stdClass());

        $cache = $this->createMock(Cache::class);
        $cache->method('store')->willReturn($driver);
        $cache->method('has')->willReturnCallback(
            static function (string $key) use (&$values, &$seen): bool {
                $seen[] = $key;

                return array_key_exists($key, $values);
            },
        );
        $cache->method('set')->willReturnCallback(
            static function (string $key, mixed $value, mixed $ttl) use (&$values, &$seen): bool {
                $seen[] = $key;
                $values[$key] = true;

                return true;
            },
        );

        $this->withThinkCache($cache, static function () use (&$seen): void {
            $store = new ThinkCacheTokenStore();

            self::assertTrue($store->tryRevokeRefresh('jti-4', 9));
            self::assertFalse($store->tryRevokeRefresh('jti-4', 9));
            self::assertContains('jwt:refresh:jti-4', $seen);
        });
    }

    public function testThinkCacheStoreReportsWriteFailureOnRevoke(): void
    {
        $cache = $this->createMock(Cache::class);
        $cache->method('set')->willReturn(false);

        $this->withThinkCache($cache, function (): void {
            $store = new ThinkCacheTokenStore();

            $this->expectException(JwtException::class);
            $this->expectExceptionCode(JwtErrorCode::CacheError->code());

            $store->revokeAccess('jti-5', 10);
        });
    }

    public function testThinkCacheStoreCanRejectNonAtomicFallback(): void
    {
        $driver = $this->createMock(Driver::class);
        $driver->method('getCacheKey')->willReturnCallback(
            static fn (string $key): string => 'app:' . $key,
        );
        $driver->method('handler')->willReturn(new \stdClass());

        $cache = $this->createMock(Cache::class);
        $cache->method('store')->willReturn($driver);

        $this->withThinkCache($cache, static function (): void {
            $store = new ThinkCacheTokenStore(true);

            try {
                $store->tryRevokeRefresh('jti-8', 9);
                self::fail('严格模式下非原子缓存必须拒绝刷新');
            } catch (JwtException $e) {
                self::assertSame(JwtErrorCode::CacheError, $e->errorCode);
            }
        });
    }

    public function testThinkCacheStoreUsesPredisSetArguments(): void
    {
        $handler = new class {
            /** @var list<mixed> */
            public array $arguments = [];

            /**
             * @param array<int|string, mixed> $arguments
             */
            public function createCommand(string $name, array $arguments = []): mixed
            {
                return null;
            }

            public function set(string $key, mixed $value, mixed ...$arguments): bool
            {
                $this->arguments = array_values($arguments);

                return true;
            }
        };

        $driver = $this->createMock(Driver::class);
        $driver->method('getCacheKey')->willReturnCallback(
            static fn (string $key): string => 'app:' . $key,
        );
        $driver->method('handler')->willReturn($handler);

        $cache = $this->createMock(Cache::class);
        $cache->method('store')->willReturn($driver);

        $this->withThinkCache($cache, static function () use ($handler): void {
            $store = new ThinkCacheTokenStore();

            self::assertTrue($store->tryRevokeRefresh('jti-predis', 12));
            self::assertSame(['NX', 'EX', 12], $handler->arguments);
        });
    }

    public function testThinkCacheStoreConvertsMemcacheTtlBeyondLimit(): void
    {
        $handler = new class {
            public int $ttl = 0;

            public function add(string $key, mixed $value, int $flags, int $ttl): bool
            {
                $this->ttl = $ttl;

                return true;
            }
        };

        $driver = $this->createMock(Driver::class);
        $driver->method('getCacheKey')->willReturnCallback(
            static fn (string $key): string => 'app:' . $key,
        );
        $driver->method('handler')->willReturn($handler);

        $cache = $this->createMock(Cache::class);
        $cache->method('store')->willReturn($driver);

        $this->withThinkCache($cache, static function () use ($handler): void {
            $store = new ThinkCacheTokenStore();
            $before = time();

            self::assertTrue($store->tryRevokeRefresh('jti-long', 2_592_001));
            self::assertGreaterThanOrEqual($before + 2_592_001, $handler->ttl);
            self::assertLessThanOrEqual(time() + 2_592_001, $handler->ttl);
        });
    }

    public function testThinkCacheStoreReportsCleanupFailureAfterExpireFailure(): void
    {
        $handler = new class {
            public function setnx(string $key, mixed $value): bool
            {
                return true;
            }

            public function expire(string $key, int $ttl): bool
            {
                return false;
            }

            public function del(string $key): bool
            {
                return false;
            }
        };

        $driver = $this->createMock(Driver::class);
        $driver->method('getCacheKey')->willReturnCallback(
            static fn (string $key): string => 'app:' . $key,
        );
        $driver->method('handler')->willReturn($handler);

        $cache = $this->createMock(Cache::class);
        $cache->method('store')->willReturn($driver);

        $this->withThinkCache($cache, static function (): void {
            $store = new ThinkCacheTokenStore();

            try {
                $store->tryRevokeRefresh('jti-cleanup', 9);
                self::fail('清理失败时必须抛 CacheError');
            } catch (JwtException $e) {
                self::assertSame(JwtErrorCode::CacheError, $e->errorCode);
                self::assertInstanceOf(\RuntimeException::class, $e->getPrevious());
            }
        });
    }

    public function testThinkCacheStoreDoesNotDoubleWrapCacheError(): void
    {
        $app = new App();
        $app->instance('cache', new \stdClass());
        $previous = Container::getInstance();
        Container::setInstance($app);

        try {
            $store = new ThinkCacheTokenStore();

            try {
                $store->tryRevokeRefresh('jti-9', 9);
                self::fail('缓存服务类型错误时必须抛 CacheError');
            } catch (JwtException $e) {
                self::assertSame(JwtErrorCode::CacheError, $e->errorCode);
                self::assertNull($e->getPrevious());
            }
        } finally {
            Container::setInstance($previous);
        }
    }

    public function testServiceVerifyExposesClaims(): void
    {
        $manager = $this->manager();
        $pair = $manager->issue('user-1', ['user_id' => 12]);

        $result = (new JwtService($manager))->verify($pair->accessToken);

        self::assertTrue($result->code->isSuccess());
        $claims = $result->claims;
        self::assertInstanceOf(Claims::class, $claims);
        self::assertSame('user-1', $claims->subject);
        self::assertSame($pair->sessionId, $claims->sessionId);
    }

    public function testServiceFailurePreservesExceptionContext(): void
    {
        $clock = new MutableClock(1_700_000_000);
        $manager = $this->manager($clock);
        $pair = $manager->issue('user-1');
        $clock->time += 931;

        $result = (new JwtService($manager))->verify($pair->accessToken);

        self::assertSame(JwtErrorCode::TokenExpired, $result->code);
        $context = $result->context;
        self::assertInstanceOf(\Firebase\JWT\ExpiredException::class, $context);
    }

    public function testAudienceMismatchIsRejected(): void
    {
        $expected = $this->manager(new MutableClock(1_700_000_000), null, 'think-jwt', 'audience-a');
        $pair = $expected->issue('user-1');
        $actual = $this->manager(new MutableClock(1_700_000_000), null, 'think-jwt', 'audience-b');

        $this->expectException(JwtException::class);
        $this->expectExceptionCode(JwtErrorCode::AudienceInvalid->code());

        $actual->verify($pair->accessToken);
    }

    public function testThinkServiceRegistersMiddlewareDependenciesAndResponseEnum(): void
    {
        $app = new App();
        $config = new Config();
        $config->set([
            'jwt'      => $this->rawConfig(),
            'response' => ['enum' => ['ExistingEnum']],
        ]);
        $app->instance('config', $config);
        $app->instance('request', new Request());

        $service = new ThinkJwtService($app);
        $service->register();
        $service->boot();

        $responseConfig = $config->get('response', []);
        self::assertIsArray($responseConfig);
        $enums = $responseConfig['enum'] ?? null;
        self::assertIsArray($enums);
        self::assertContains(JwtErrorCode::class, $enums);
        self::assertContains('ExistingEnum', $enums);

        self::assertInstanceOf(JwtConfig::class, $app->make(JwtConfig::class));
        self::assertInstanceOf(Authenticate::class, $app->make(Authenticate::class));
    }

    public function testThinkServiceDefersJwtConfigValidationUntilResolution(): void
    {
        $app = new App();
        $config = new Config();
        $config->set(['response' => []]);
        $app->instance('config', $config);
        $app->instance('request', new Request());

        $service = new ThinkJwtService($app);
        $service->register();
        $service->boot();

        self::assertTrue($app->bound(JwtConfig::class));

        $this->expectException(JwtException::class);
        $this->expectExceptionCode(JwtErrorCode::KeyInvalid->code());

        $app->make(JwtConfig::class);
    }

    public function testConfigRejectsAsymmetricKeyWithoutVerificationKey(): void
    {
        $raw = $this->rawConfig();
        /** @var array<string, array<string, string>> $keys */
        $keys = $raw['keys'];
        $keys['main'] = ['algorithm' => 'RS256', 'secret' => 'not-a-pem'];
        $raw['keys'] = $keys;

        $this->expectException(JwtException::class);
        $this->expectExceptionCode(JwtErrorCode::KeyInvalid->code());

        JwtConfig::fromArray($raw);
    }

    public function testConfigAcceptsRsaKeyPairAndVerifiesWithPublicKey(): void
    {
        if (!extension_loaded('openssl')) {
            self::markTestSkipped('openssl extension is required for RS256.');
        }

        $privateKey = <<<'PEM'
        -----BEGIN RSA PRIVATE KEY-----
        MIIEowIBAAKCAQEAuzWHNM5f+amCjQztc5QTfJfzCC5J4nuW+L/aOxZ4f8J3Frew
        M2c/dufrnmedsApb0By7WhaHlcqCh/ScAPyJhzkPYLae7bTVro3hok0zDITR8F6S
        JGL42JAEUk+ILkPI+DONM0+3vzk6Kvfe548tu4czCuqU8BGVOlnp6IqBHhAswNMM
        78pos/2z0CjPM4tbeXqSTTbNkXRboxjU29vSopcT51koWOgiTf3C7nJUoMWZHZI5
        HqnIhPAG9yv8HAgNk6CMk2CadVHDo4IxjxTzTTqo1SCSH2pooJl9O8at6kkRYsrZ
        WwsKlOFE2LUce7ObnXsYihStBUDoeBQlGG/BwQIDAQABAoIBAFtGaOqNKGwggn9k
        6yzr6GhZ6Wt2rh1Xpq8XUz514UBhPxD7dFRLpbzCrLVpzY80LbmVGJ9+1pJozyWc
        VKeCeUdNwbqkr240Oe7GTFmGjDoxU+5/HX/SJYPpC8JZ9oqgEA87iz+WQX9hVoP2
        oF6EB4ckDvXmk8FMwVZW2l2/kd5mrEVbDaXKxhvUDf52iVD+sGIlTif7mBgR99/b
        c3qiCnxCMmfYUnT2eh7Vv2LhCR/G9S6C3R4lA71rEyiU3KgsGfg0d82/XWXbegJW
        h3QbWNtQLxTuIvLq5aAryV3PfaHlPgdgK0ft6ocU2de2FagFka3nfVEyC7IUsNTK
        bq6nhAECgYEA7d/0DPOIaItl/8BWKyCuAHMss47j0wlGbBSHdJIiS55akMvnAG0M
        39y22Qqfzh1at9kBFeYeFIIU82ZLF3xOcE3z6pJZ4Dyvx4BYdXH77odo9uVK9s1l
        3T3BlMcqd1hvZLMS7dviyH79jZo4CXSHiKzc7pQ2YfK5eKxKqONeXuECgYEAyXlG
        vonaus/YTb1IBei9HwaccnQ/1HRn6MvfDjb7JJDIBhNClGPt6xRlzBbSZ73c2QEC
        6Fu9h36K/HZ2qcLd2bXiNyhIV7b6tVKk+0Psoj0dL9EbhsD1OsmE1nTPyAc9XZbb
        OPYxy+dpBCUA8/1U9+uiFoCa7mIbWcSQ+39gHuECgYAz82pQfct30aH4JiBrkNqP
        nJfRq05UY70uk5k1u0ikLTRoVS/hJu/d4E1Kv4hBMqYCavFSwAwnvHUo51lVCr/y
        xQOVYlsgnwBg2MX4+GjmIkqpSVCC8D7j/73MaWb746OIYZervQ8dbKahi2HbpsiG
        8AHcVSA/agxZr38qvWV54QKBgCD5TlDE8x18AuTGQ9FjxAAd7uD0kbXNz2vUYg9L
        hFL5tyL3aAAtUrUUw4xhd9IuysRhW/53dU+FsG2dXdJu6CxHjlyEpUJl2iZu/j15
        YnMzGWHIEX8+eWRDsw/+Ujtko/B7TinGcWPz3cYl4EAOiCeDUyXnqnO1btCEUU44
        DJ1BAoGBAJuPD27ErTSVtId90+M4zFPNibFP50KprVdc8CR37BE7r8vuGgNYXmnI
        RLnGP9p3pVgFCktORuYS2J/6t84I3+A17nEoB4xvhTLeAinAW/uTQOUmNicOP4Ek
        2MsLL2kHgL8bLTmvXV4FX+PXphrDKg1XxzOYn0otuoqdAQrkK4og
        -----END RSA PRIVATE KEY-----
        PEM;

        $publicKey = <<<'PEM'
        -----BEGIN PUBLIC KEY-----
        MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAuzWHNM5f+amCjQztc5QT
        fJfzCC5J4nuW+L/aOxZ4f8J3FrewM2c/dufrnmedsApb0By7WhaHlcqCh/ScAPyJ
        hzkPYLae7bTVro3hok0zDITR8F6SJGL42JAEUk+ILkPI+DONM0+3vzk6Kvfe548t
        u4czCuqU8BGVOlnp6IqBHhAswNMM78pos/2z0CjPM4tbeXqSTTbNkXRboxjU29vS
        opcT51koWOgiTf3C7nJUoMWZHZI5HqnIhPAG9yv8HAgNk6CMk2CadVHDo4IxjxTz
        TTqo1SCSH2pooJl9O8at6kkRYsrZWwsKlOFE2LUce7ObnXsYihStBUDoeBQlGG/B
        wQIDAQAB
        -----END PUBLIC KEY-----
        PEM;

        $raw = $this->rawConfig();
        /** @var array<string, array<string, string>> $keys */
        $keys = $raw['keys'];
        $keys['main'] = [
            'algorithm'  => 'RS256',
            'secret'     => $privateKey,
            'public_key' => $publicKey,
        ];
        $raw['keys'] = $keys;

        $config = JwtConfig::fromArray($raw);
        self::assertSame($publicKey, $config->keys->active()->verificationKey);

        $manager = $this->managerForConfig($config, new MutableClock(1_700_000_000));
        $pair = $manager->issue('user-1', ['role' => 'admin']);

        self::assertSame(['role' => 'admin'], $manager->verify($pair->accessToken)->data);
    }

    public function testConfigRejectsMismatchedRsaPublicKey(): void
    {
        if (!extension_loaded('openssl')) {
            self::markTestSkipped('openssl extension is required for RS256.');
        }

        $privateKey = <<<'PEM'
        -----BEGIN PRIVATE KEY-----
        MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQCnbyJUn8opHQFx
        2AtxLimF9y7+cvl+OgJWOyfOBSKMRWW7cjwN4aJzK9IOXEOEcfTuaenQLU1qdkGi
        NXw2T/PAVHqlfk3EcjauWXPPpqSLk0LSFwSJa9Z2NRQWT9i9opDMm8sZnulaWfG9
        vSO8jAuz3L2MXh415pRtmnt1nBdGIYRQjEEz3uznYdmLNIv/xg/cT9/qHOU/ZfM5
        3UOT6QkJqwgvGxivv1w4fbroHJ/94n83RytPc6lPJ4VPkbTyQHO4uuKXY/mWeruW
        0ZzIHInUmb/T+4OT1Afs1NsO4f+3sRiJGSwWBFLt4ZWkh7ORcsl+mUZVz7aDJ/Yg
        +0t56mcrAgMBAAECggEAIUlZ1OMTiMrob56Y375iqOx0XkezTCHyNvx5tF6W+LYP
        PI3AXK4f4q+yigJTtfAF1qQdxLJM8r5h3AKwGAgbGIBzBZWvlj9ymYTVHlIt4kW7
        ghLrZvqWX1e8D5d+Km04RkUuwoAyOjEpeyQwB5r79J0M3ewUK3kUxxlwM/h9NAbA
        /yrL1grRhJHClIOa3UQ+u6zKtZEdQYsX3szinXon9hNXbPmEFRH48CuTvZUhr358
        r3oza2u0NikYp0oceD+H6sgWLwZ4z9GP8gA4TMCOz6GT/ZjB+35nVjpsgcMkRrCY
        tw2h0BxDYaiYz9gpPCUgGQctD34NGEEXXK7ODT6/gQKBgQDmrhg/dcyfME8UtiTl
        gxVDc0fCWwCQfJiSOflSK6q1tlm/DbaPYaLDBXsqvAEIOYhDTPiOXHVAj07dhH2X
        4ZYLZAxGwpWy8dK5jJGYJQ6HqdrsYQkJ7xO523q85ur2h2RaLFNkvN16At58zgFg
        iiOl6yvR4vIlOYkxpoRXdKxZwQKBgQC5z+JuYc8dSy2WCzp0+bYzqiLtlw1XwRYC
        3aXdhAzwtIhAk79870l+ut59hdNC866o9wqhogolg9V01lJ2f3ahbFGxFrapZAZs
        bOvlpt6L3BrExKaFvfjlWUAgyQzTRsy+10EdZNxZrQ+Vjs7shDUZl2krdgveEVzp
        0J61ENbD6wKBgQC4+ZFoEcXrQImpSgV8JQi/9YjtSJvDQKX3W5WZVnqlC3wbv5tM
        jjY9u/9v3SHWvouNrAMD5RAAnOnYp40uZS40JB3T/+SagV9Aen+lSNHF52YtdgIR
        fSyMNHrPTzvKQ/csd67HcMsIM5TE70wbZaoAOfwBacJSJzjkH2qv1lb+AQKBgEBe
        OpOAgI4mT+lthFenda3aH3Vs4Wtn8ScW/3GIYC82awjr5ebyweQL+i1DodbMsdHI
        mr85cghi7hwmbrSsHT14V6hgNPDjPLJs3R9WOjv7CK7nbMRh9goFbAivfSjnmt/1
        k5IKMadDI2Xs7dPTTM3LvNwYba4FF8nLwl75MVz3AoGAfVsaHDeRfMz/a37kPoyp
        8WvP7AuBXXpHi7Y0kYTpmmrepV+7gKtDWG7Z1qehxzeACqKRlcf+u0JdzYCw33Fl
        Xto+ES7XQW37hhINNilNAi8/jftAET6qjU6NSs0K8CEmoJkY6dr7s+B3tJ964R+m
        qIkwahNonjfw4mh4PV1NXXo=
        -----END PRIVATE KEY-----
        PEM;

        $publicKey = <<<'PEM'
        -----BEGIN PUBLIC KEY-----
        MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAuzWHNM5f+amCjQztc5QT
        fJfzCC5J4nuW+L/aOxZ4f8J3FrewM2c/dufrnmedsApb0By7WhaHlcqCh/ScAPyJ
        hzkPYLae7bTVro3hok0zDITR8F6SJGL42JAEUk+ILkPI+DONM0+3vzk6Kvfe548t
        u4czCuqU8BGVOlnp6IqBHhAswNMM78pos/2z0CjPM4tbeXqSTTbNkXRboxjU29vS
        opcT51koWOgiTf3C7nJUoMWZHZI5HqnIhPAG9yv8HAgNk6CMk2CadVHDo4IxjxTz
        TTqo1SCSH2pooJl9O8at6kkRYsrZWwsKlOFE2LUce7ObnXsYihStBUDoeBQlGG/B
        wQIDAQAB
        -----END PUBLIC KEY-----
        PEM;

        $raw = $this->rawConfig();
        /** @var array<string, array<string, string>> $keys */
        $keys = $raw['keys'];
        $keys['main'] = [
            'algorithm'  => 'RS256',
            'secret'     => $privateKey,
            'public_key' => $publicKey,
        ];
        $raw['keys'] = $keys;

        $this->expectException(JwtException::class);
        $this->expectExceptionCode(JwtErrorCode::KeyInvalid->code());

        JwtConfig::fromArray($raw);
    }

    public function testConfigAcceptsEdDsaKeyPairAndVerifiesWithPublicKey(): void
    {
        if (!extension_loaded('sodium')) {
            self::markTestSkipped('sodium extension is required for EdDSA.');
        }

        $keyPair = sodium_crypto_sign_keypair();
        $secret = rtrim(strtr(base64_encode(sodium_crypto_sign_secretkey($keyPair)), '+/', '-_'), '=');
        $publicKey = rtrim(strtr(base64_encode(sodium_crypto_sign_publickey($keyPair)), '+/', '-_'), '=');

        $raw = $this->rawConfig();
        /** @var array<string, array<string, string>> $keys */
        $keys = $raw['keys'];
        $keys['main'] = [
            'algorithm'  => 'EdDSA',
            'secret'     => $secret,
            'public_key' => $publicKey,
        ];
        $raw['keys'] = $keys;

        $config = JwtConfig::fromArray($raw);
        self::assertSame($publicKey, $config->keys->active()->verificationKey);

        $manager = $this->managerForConfig($config, new MutableClock(1_700_000_000));
        $pair = $manager->issue('user-1');

        self::assertSame('user-1', $manager->verify($pair->accessToken)->subject());
    }

    private function accessOnlyManager(
        ?Clock $clock = null,
        ?InMemoryTokenStore $store = null,
    ): TokenManager {
        $raw = $this->rawConfig();
        $raw['token_mode'] = TokenMode::AccessOnly->value;

        return $this->managerForConfig(JwtConfig::fromArray($raw), $clock, $store);
    }

    private function refreshTokenOf(TokenPair $pair): string
    {
        if ($pair->refreshToken === null) {
            self::fail('Expected a refresh token.');
        }

        return $pair->refreshToken;
    }

    /**
     * @param callable(array<string, mixed>): array<string, mixed> $mutate
     */
    private function reencodePayload(string $token, callable $mutate): string
    {
        $parts = explode('.', $token);
        if (count($parts) !== 3) {
            self::fail('无法解析 JWT 分段');
        }

        $header = json_decode($this->decodeBase64Url($parts[0]), true);
        $payload = json_decode($this->decodeBase64Url($parts[1]), true);
        if (!is_array($header) || !is_array($payload)) {
            self::fail('无法解析 JWT header 或 payload');
        }
        $algorithm = $header['alg'] ?? null;
        $keyId = $header['kid'] ?? null;
        if (!is_string($algorithm) || !is_string($keyId)) {
            self::fail('JWT header 缺少 alg 或 kid');
        }

        $normalized = [];
        foreach ($payload as $key => $value) {
            $normalized[(string) $key] = $value;
        }

        /** @var array<string, mixed> $payload */
        $payload = $mutate($normalized);

        return JWT::encode($payload, self::SECRET, $algorithm, $keyId);
    }

    private function decodeBase64Url(string $value): string
    {
        $decoded = base64_decode(strtr($value, '-_', '+/'), true);

        return $decoded === false ? '' : $decoded;
    }

    private function request(string $authorization = ''): Request
    {
        $request = new Request();
        if ($authorization !== '') {
            $request->withHeader(['authorization' => $authorization]);
        }

        return $request;
    }

    private function service(): JwtService
    {
        return new JwtService($this->manager());
    }

    private function formatter(): Formatter
    {
        return new ResponseFormatter(ResponseConfig::fromArray([
            'enum' => JwtErrorCode::class,
        ]));
    }

    /**
     * @param callable(): void $assertions
     */
    private function withThinkCache(Cache $cache, callable $assertions): void
    {
        $app = new App();
        $app->instance('cache', $cache);
        $previous = Container::getInstance();
        Container::setInstance($app);

        try {
            $assertions();
        } finally {
            Container::setInstance($previous);
        }
    }

    private function manager(
        ?Clock $clock = null,
        ?InMemoryTokenStore $store = null,
        string $issuer = 'think-jwt',
        ?string $audience = null,
        ?int $leeway = null,
        ?IdGenerator $ids = null,
    ): TokenManager {
        $raw = $this->rawConfig();
        $raw['issuer'] = $issuer;
        if ($audience !== null) {
            $raw['audience'] = $audience;
        }
        if ($leeway !== null) {
            $raw['leeway'] = $leeway;
        }

        return $this->managerForConfig(JwtConfig::fromArray($raw), $clock, $store, $ids);
    }

    private function managerForConfig(
        JwtConfig $config,
        ?Clock $clock = null,
        ?InMemoryTokenStore $store = null,
        ?IdGenerator $ids = null,
    ): TokenManager {
        $clock ??= new MutableClock(1_700_000_000);
        $store ??= new InMemoryTokenStore($clock);

        return new TokenManager(
            $config,
            $clock,
            $ids ?? new SequentialIdGenerator(),
            $store,
            new TokenDecoder($config, new HeaderInspector(), $clock),
        );
    }

    private function config(): JwtConfig
    {
        return JwtConfig::fromArray($this->rawConfig());
    }

    /**
     * @return array<string, mixed>
     */
    private function rawConfig(): array
    {
        return [
            'token_mode'           => TokenMode::AccessRefresh->value,
            'active_key_id'        => 'main',
            'keys'                 => [
                'main' => [
                    'algorithm' => 'HS256',
                    'secret'    => self::SECRET,
                ],
            ],
            'access_ttl'           => 900,
            'refresh_ttl'          => 604800,
            'absolute_session_ttl' => 2592000,
            'leeway'               => 0,
            'issuer'               => 'think-jwt',
            'audience'             => 'think-jwt-client',
        ];
    }
}
