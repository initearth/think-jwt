<?php

declare(strict_types=1);

namespace tests;

use Firebase\JWT\JWT;
use Initearth\ThinkEnums\contract\EnhancedEnum;
use Initearth\ThinkEnums\contract\EnumLabeler;
use Initearth\ThinkEnums\i18n\EnumI18n;
use Initearth\ThinkJwt\adapter\think\BearerTokenExtractor;
use Initearth\ThinkJwt\adapter\think\middleware\Authenticate;
use Initearth\ThinkJwt\adapter\think\Service as ThinkJwtService;
use Initearth\ThinkJwt\adapter\thinkresponse\ResponsiveJwtException;
use Initearth\ThinkJwt\adapter\thinkresponse\ResultRenderer;
use Initearth\ThinkJwt\application\JwtService;
use Initearth\ThinkJwt\config\JwtConfig;
use Initearth\ThinkJwt\contract\AccessRevocationStore;
use Initearth\ThinkJwt\contract\AtomicClaimDriver;
use Initearth\ThinkJwt\contract\Clock;
use Initearth\ThinkJwt\contract\IdGenerator;
use Initearth\ThinkJwt\contract\RefreshReplayGuard;
use Initearth\ThinkJwt\contract\ResponseCode;
use Initearth\ThinkJwt\contract\Result;
use Initearth\ThinkJwt\contract\SessionRevocationStore;
use Initearth\ThinkJwt\contract\TokenManager as TokenManagerContract;
use Initearth\ThinkJwt\domain\HeaderInspector;
use Initearth\ThinkJwt\domain\scheme\AccessOnlyScheme;
use Initearth\ThinkJwt\domain\scheme\AccessRefreshScheme;
use Initearth\ThinkJwt\domain\scheme\TokenScheme;
use Initearth\ThinkJwt\domain\TokenDecoder;
use Initearth\ThinkJwt\domain\TokenManager;
use Initearth\ThinkJwt\enum\AtomicClaimDriverType;
use Initearth\ThinkJwt\enum\JwtErrorCode;
use Initearth\ThinkJwt\enum\TokenMode;
use Initearth\ThinkJwt\exception\JwtException;
use Initearth\ThinkJwt\infrastructure\atomicclaim\AtomicClaimDriverFactory;
use Initearth\ThinkJwt\infrastructure\atomicclaim\MemcachedAtomicClaimDriver;
use Initearth\ThinkJwt\infrastructure\atomicclaim\PhpRedisAtomicClaimDriver;
use Initearth\ThinkJwt\infrastructure\atomicclaim\PredisAtomicClaimDriver;
use Initearth\ThinkJwt\infrastructure\InMemoryTokenStore;
use Initearth\ThinkJwt\infrastructure\ThinkCacheTokenStore;
use Initearth\ThinkJwt\valueobject\Claims;
use Initearth\ThinkJwt\valueobject\TokenPair;
use Initearth\ThinkResponse\contract\DescribedEnum;
use Initearth\ThinkResponse\contract\Formatter as FormatterContract;
use Initearth\ThinkResponse\contract\ResponsiveException;
use Initearth\ThinkResponse\enums\ResponseStatus;
use Initearth\ThinkResponse\Response;
use Initearth\ThinkResponse\Service as ThinkResponseService;
use Initearth\ThinkResponse\support\Formatter as ResponseFormatter;
use Initearth\ThinkResponse\support\formatting\DataNormalizer;
use Initearth\ThinkResponse\support\formatting\MessageResolver;
use Initearth\ThinkResponse\support\formatting\PaginationFormatter;
use Initearth\ThinkResponse\support\formatting\ResponseFactory;
use Initearth\ThinkResponse\support\NullEnumLabeler;
use Initearth\ThinkResponse\value\ResponseConfig;
use Initearth\ThinkResponse\value\ResponseContext;
use PHPUnit\Framework\TestCase;
use tests\Support\MutableClock;
use tests\Support\SequentialIdGenerator;
use think\App;
use think\Cache;
use think\cache\Driver;
use think\Config;
use think\Container;
use think\Lang;
use think\Request;

require_once dirname(__DIR__, 2) . '/vendor/topthink/framework/src/helper.php';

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
        self::assertSame(ResponseStatus::SUCCESS, JwtErrorCode::Success->status());
        self::assertTrue(JwtErrorCode::TokenRefreshed->isSuccess());

        self::assertSame(401, JwtErrorCode::TokenExpired->httpStatus());
        self::assertSame(ResponseStatus::ERROR, JwtErrorCode::TokenExpired->status());
        self::assertFalse(JwtErrorCode::TokenExpired->isSuccess());

        self::assertSame(500, JwtErrorCode::CacheError->httpStatus());
        self::assertSame(ResponseStatus::FAIL, JwtErrorCode::CacheError->status());
    }

    public function testAllErrorCodesKeepPrefixDerivedStatus(): void
    {
        $renderer = $this->renderer();

        foreach (JwtErrorCode::cases() as $code) {
            if ($code->code() < 400000) {
                continue;
            }

            $expected = $code->code() >= 500000 ? ResponseStatus::FAIL : ResponseStatus::ERROR;
            self::assertSame($expected, $code->status(), $code->name);

            $payload = $renderer->toArray(Result::failure($code));
            self::assertSame(
                $expected === ResponseStatus::FAIL ? 'fail' : 'error',
                $payload['status'] ?? null,
                $code->name,
            );
        }
    }

    public function testErrorCodeImplementsSharedEnumAndDescriptionContracts(): void
    {
        $labels = $this->labels();

        self::assertInstanceOf(ResponseCode::class, JwtErrorCode::TokenExpired);
        self::assertInstanceOf(EnhancedEnum::class, JwtErrorCode::TokenExpired);
        self::assertInstanceOf(DescribedEnum::class, JwtErrorCode::TokenExpired);
        self::assertSame(JwtErrorCode::TokenExpired, JwtErrorCode::fromValue(401006));
        self::assertSame('令牌已过期', JwtErrorCode::TokenExpired->label($labels));
        self::assertSame('令牌已过期', JwtErrorCode::TokenExpired->responseDescription($labels));
    }

    public function testReadmeErrorCodeTableMatchesMessages(): void
    {
        $readme = file_get_contents(dirname(__DIR__, 2) . '/README.md');
        self::assertIsString($readme);

        $section = strstr($readme, '主要错误码：');
        self::assertIsString($section);
        $table = strstr($section, '消息文案内置于', true);
        self::assertIsString($table);

        preg_match_all('/^\|\s*`(\d{6})`\s*\|\s*([^|]+?)\s*\|$/mu', $table, $matches, PREG_SET_ORDER);

        $documented = [];
        foreach ($matches as $match) {
            $documented[(int) $match[1]] = $match[2];
        }
        ksort($documented);

        $expected = JwtErrorCode::messages();
        ksort($expected);

        self::assertSame($expected, $documented);
    }

    public function testDescriptionUsesRegisteredLanguagePack(): void
    {
        $labels = new class (new Lang(new App()), sys_get_temp_dir()) extends EnumI18n {
            protected function load(string $langset, string $group): array
            {
                return $group === 'api'
                    ? [JwtErrorCode::class => ['TokenExpired' => '自定义文案']]
                    : [];
            }
        };
        $code = JwtErrorCode::TokenExpired;

        self::assertSame(['自定义文案', '自定义文案'], [
            $code->label($labels, 'api'),
            $code->responseDescription($labels, 'api'),
        ]);
    }

    public function testBuiltinFallbackOnlyMatchesExactEnumKey(): void
    {
        $labels = $this->labels();

        self::assertSame('令牌已过期', JwtErrorCode::TokenExpired->label($labels));
        self::assertSame('Tokenexpired', JwtErrorCode::TokenExpired->label($labels, 'api'));
        self::assertNull(JwtErrorCode::TokenExpired->responseDescription($labels, 'api'));
    }

    public function testConfigIsBuiltFromTypedConfiguration(): void
    {
        $config = $this->config();

        self::assertSame('main', $config->keys->activeId);
        self::assertSame(900, $config->accessTtl);
        self::assertSame(604800, $config->refreshTtl);
        self::assertSame(2592000, $config->absoluteSessionTtl);
        self::assertSame(TokenMode::AccessRefresh, $config->mode);
        self::assertSame(AtomicClaimDriverType::PhpRedis, $config->atomicClaimDriver);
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
        self::assertSame(AtomicClaimDriverType::PhpRedis, $config->atomicClaimDriver);
    }

    public function testConfigRejectsInvalidTokenMode(): void
    {
        $raw = $this->rawConfig();
        $raw['token_mode'] = 'unknown';

        $this->expectException(JwtException::class);
        $this->expectExceptionCode(JwtErrorCode::ConfigInvalid->code());

        JwtConfig::fromArray($raw);
    }

    public function testConfigRejectsInvalidAtomicClaimDriver(): void
    {
        $raw = $this->rawConfig();
        $raw['atomic_claim_driver'] = 'file';

        $this->expectException(JwtException::class);
        $this->expectExceptionCode(JwtErrorCode::ConfigInvalid->code());

        JwtConfig::fromArray($raw);
    }

    public function testPublishedAndExampleConfigStayInSync(): void
    {
        $root = dirname(__DIR__, 2);
        $published = file_get_contents($root . '/config/config.php');
        $example = file_get_contents($root . '/examples/config/jwt.php');
        self::assertIsString($published);
        self::assertIsString($example);

        $normalize = static fn (string $content): string => str_replace(["\r\n", "\r"], "\n", $content);

        self::assertSame($normalize($published), $normalize($example));
    }

    public function testSchemesFollowConfiguredMode(): void
    {
        $clock = new MutableClock(1_700_000_000);
        $ids = new SequentialIdGenerator();
        $accessOnlyConfig = $this->accessOnlyConfig();
        $accessRefreshConfig = $this->config();
        $decoder = new TokenDecoder($accessRefreshConfig, new HeaderInspector(), $clock);

        $accessOnly = new AccessOnlyScheme($accessOnlyConfig, $clock, $ids, $decoder);
        $accessRefresh = new AccessRefreshScheme($accessRefreshConfig, $clock, $ids, $decoder);

        self::assertSame(TokenMode::AccessOnly, $accessOnly->mode());
        self::assertFalse($accessOnly->supportsRefresh());
        self::assertSame(TokenMode::AccessRefresh, $accessRefresh->mode());
        self::assertTrue($accessRefresh->supportsRefresh());

        self::assertNull($accessOnly->issue('user-1', [])->refreshToken);
        self::assertNotNull($accessRefresh->issue('user-1', [])->refreshToken);
    }

    public function testIssueAndVerifyRoundTrip(): void
    {
        $manager = $this->manager();
        $pair = $manager->issue('user-1', ['user_id' => 12]);

        $context = $manager->verify($pair->accessToken);

        self::assertSame('user-1', $context->subject);
        self::assertSame(['user_id' => 12], $context->data);
        self::assertSame($pair->sessionId, $context->claims->sessionId);
    }

    public function testAccessOnlyIssuesSingleTokenAndSupportsLogout(): void
    {
        $manager = $this->accessOnlyManager();
        $pair = $manager->issue('user-1', ['user_id' => 12]);

        self::assertNull($pair->refreshToken);
        self::assertArrayNotHasKey('refresh_token', $pair->toArray());
        self::assertSame('user-1', $manager->verify($pair->accessToken)->subject);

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

        self::assertSame('user-1', $manager->verify($replacement->accessToken)->subject);
        self::assertSame('user-1', $manager->verify($pair->accessToken)->subject);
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
        self::assertSame('user-1', $manager->verify($refreshed->accessToken)->subject);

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

        $failingIds = new class () implements IdGenerator {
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

        // 合法 base64url 但签名值已改变 → SignatureInvalid。
        $parts[2] = rtrim(strtr(base64_encode(str_repeat("\x01", 32)), '+/', '-_'), '=');

        $this->expectException(JwtException::class);
        $this->expectExceptionCode(JwtErrorCode::SignatureInvalid->code());

        $manager->verify(implode('.', $parts));
    }

    public function testNonCanonicalBase64UrlIsRejected(): void
    {
        $manager = $this->manager();
        $pair = $manager->issue('user-1');
        $parts = explode('.', $pair->accessToken);

        // base64url 不允许填充符；带 '=' 的变体必须被拒绝。
        $parts[2] .= '=';

        $this->expectException(JwtException::class);
        $this->expectExceptionCode(JwtErrorCode::InvalidToken->code());

        $manager->verify(implode('.', $parts));
    }

    public function testOversizedTokenIsRejected(): void
    {
        $manager = $this->manager();

        $this->expectException(JwtException::class);
        $this->expectExceptionCode(JwtErrorCode::InvalidToken->code());

        $manager->verify(str_repeat('x', 16385));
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

    public function testTokenWithIssuedAtAfterExpirationIsRejected(): void
    {
        $manager = $this->manager();
        $pair = $manager->issue('user-1');
        $token = $this->reencodePayload(
            $pair->accessToken,
            static function (array $payload): array {
                $exp = $payload['exp'] ?? null;
                if (is_int($exp)) {
                    $payload['iat'] = $exp + 1;
                }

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

        self::assertSame('user-1', $newManager->verify($oldPair->accessToken)->subject);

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
        $renderer = $this->renderer();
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

    public function testRendererHonoursThinkResponseMessageConfig(): void
    {
        $config = ResponseConfig::fromArray([
            'enum'     => JwtErrorCode::class,
            'messages' => [401005 => '配置覆盖消息'],
        ]);
        $renderer = $this->renderer($config, new NullEnumLabeler());

        $payload = $renderer->toArray($this->service()->verify(''));

        self::assertSame('配置覆盖消息', $payload['message']);
        self::assertSame(['status', 'code', 'message', 'data', 'error'], array_keys($payload));
    }

    public function testRendererRenderPreservesErrorAndFailCodes(): void
    {
        $renderer = $this->renderer();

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

        self::assertSame('abc.def.ghi', (new BearerTokenExtractor())->extract($request));
    }

    public function testBearerExtractorFallsBackToServerHeaders(): void
    {
        $http = new Request();
        $http->withServer(['HTTP_AUTHORIZATION' => 'bearer fallback-token']);
        self::assertSame('fallback-token', (new BearerTokenExtractor())->extract($http));

        $redirect = new Request();
        $redirect->withServer(['REDIRECT_HTTP_AUTHORIZATION' => 'Bearer redirected-token']);
        self::assertSame('redirected-token', (new BearerTokenExtractor())->extract($redirect));
    }

    public function testBearerExtractorRejectsNonBearerScheme(): void
    {
        $request = $this->request('Basic abc.def.ghi');

        self::assertSame('', (new BearerTokenExtractor())->extract($request));
    }

    public function testBearerExtractorRejectsEmbeddedWhitespace(): void
    {
        $request = $this->request("Bearer abc.def.ghi\ninjected");

        self::assertSame('', (new BearerTokenExtractor())->extract($request));
    }

    public function testMiddlewareInjectsAuthenticatedData(): void
    {
        $manager = $this->manager();
        $service = new JwtService($manager);
        $pair = $manager->issue('user-1', ['user_id' => 12]);
        $request = $this->request('Bearer ' . $pair->accessToken);

        $result = (new Authenticate($service, new BearerTokenExtractor()))->handle(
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

        (new Authenticate($this->service(), new BearerTokenExtractor()))->handle(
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

    public function testInMemoryStoreClaimRefreshIsAtomic(): void
    {
        $clock = new MutableClock(1_700_000_000);
        $store = new InMemoryTokenStore($clock);

        self::assertTrue($store->claimRefresh('jti-1', 10));
        self::assertFalse($store->claimRefresh('jti-1', 10));

        $clock->time += 11;

        self::assertTrue($store->claimRefresh('jti-1', 10));
        self::assertFalse($store->claimRefresh('jti-1', 0));
    }

    public function testThinkCacheStoreClaimsRefreshWithPrefixedKey(): void
    {
        $handler = new class () {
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

        $cache = $this->cacheWithHandler($handler);

        $store = new ThinkCacheTokenStore($cache, new PhpRedisAtomicClaimDriver($cache));

        self::assertTrue($store->claimRefresh('jti-2', 12));
        self::assertCount(1, $handler->calls);
        self::assertSame('app:jwt:refresh:jti-2', $handler->calls[0]['key']);
        self::assertSame(['NX', 'EX' => 12], $handler->calls[0]['options']);

        $handler->acquired = false;
        self::assertFalse($store->claimRefresh('jti-2', 12));
    }

    public function testPredisClaimDriverUsesPositionalSetArguments(): void
    {
        $status = new class () {
            public function __toString(): string
            {
                return 'OK';
            }
        };
        $handler = new class ($status) {
            /** @var list<mixed> */
            public array $arguments = [];

            public bool $accepted = true;

            public function __construct(private object $status)
            {
            }

            public function set(string $key, mixed $value, mixed ...$arguments): ?object
            {
                $this->arguments = array_values($arguments);

                return $this->accepted ? $this->status : null;
            }
        };

        $cache = $this->cacheWithHandler($handler);
        $driver = new PredisAtomicClaimDriver($cache);

        self::assertTrue($driver->claim('jwt:refresh:jti-predis', 12));
        self::assertSame(['NX', 'EX', 12], $handler->arguments);

        $handler->accepted = false;
        self::assertFalse($driver->claim('jwt:refresh:jti-predis', 12));
    }

    public function testMemcachedClaimDriverConvertsLongTtl(): void
    {
        $clock = new MutableClock(1_700_000_000);
        $handler = new class () {
            /** @var list<array{key:string, expiration:int}> */
            public array $calls = [];

            public function add(string $key, mixed $value, int $expiration): bool
            {
                $this->calls[] = ['key' => $key, 'expiration' => $expiration];

                return true;
            }
        };

        $cache = $this->cacheWithHandler($handler);
        $driver = new MemcachedAtomicClaimDriver($cache, $clock);

        self::assertTrue($driver->claim('jwt:refresh:jti-long', 2_592_001));
        self::assertSame('app:jwt:refresh:jti-long', $handler->calls[0]['key']);
        self::assertSame(1_702_592_001, $handler->calls[0]['expiration']);

        self::assertTrue($driver->claim('jwt:refresh:jti-short', 11));
        self::assertSame(11, $handler->calls[1]['expiration']);
    }

    public function testAtomicClaimDriverRejectsBackendWithoutPrimitive(): void
    {
        $cache = $this->cacheWithHandler(new \stdClass());
        $driver = new PhpRedisAtomicClaimDriver($cache);

        $this->expectException(JwtException::class);
        $this->expectExceptionCode(JwtErrorCode::CacheError->code());

        $driver->claim('jwt:refresh:jti-1', 12);
    }

    public function testAtomicClaimDriverFactoryCreatesSupportedDrivers(): void
    {
        $cache = $this->createMock(Cache::class);
        $clock = new MutableClock(1_700_000_000);
        $factory = new AtomicClaimDriverFactory();

        self::assertInstanceOf(
            PhpRedisAtomicClaimDriver::class,
            $factory->create(AtomicClaimDriverType::PhpRedis, $cache, $clock),
        );
        self::assertInstanceOf(
            PredisAtomicClaimDriver::class,
            $factory->create(AtomicClaimDriverType::Predis, $cache, $clock),
        );
        self::assertInstanceOf(
            MemcachedAtomicClaimDriver::class,
            $factory->create(AtomicClaimDriverType::Memcached, $cache, $clock),
        );
    }

    public function testThinkCacheStoreSkipsClaimWithoutTtl(): void
    {
        $driver = $this->createMock(AtomicClaimDriver::class);
        $driver->expects(self::never())->method('claim');

        $store = new ThinkCacheTokenStore($this->createMock(Cache::class), $driver);

        self::assertFalse($store->claimRefresh('jti-0', 0));
    }

    public function testThinkCacheStoreWrapsClaimDriverFailure(): void
    {
        $driver = $this->createMock(AtomicClaimDriver::class);
        $driver->method('claim')->willThrowException(new \RuntimeException('claim unavailable'));

        $store = new ThinkCacheTokenStore($this->createMock(Cache::class), $driver);

        try {
            $store->claimRefresh('jti-9', 9);
            self::fail('驱动异常必须转换为 CacheError');
        } catch (JwtException $e) {
            self::assertSame(JwtErrorCode::CacheError, $e->errorCode);
            self::assertInstanceOf(\RuntimeException::class, $e->getPrevious());
        }
    }

    public function testThinkCacheStoreDoesNotDoubleWrapCacheError(): void
    {
        $driver = $this->createMock(AtomicClaimDriver::class);
        $driver->method('claim')->willThrowException(JwtException::of(JwtErrorCode::CacheError));

        $store = new ThinkCacheTokenStore($this->createMock(Cache::class), $driver);

        try {
            $store->claimRefresh('jti-9', 9);
            self::fail('CacheError 不应被重复包装');
        } catch (JwtException $e) {
            self::assertSame(JwtErrorCode::CacheError, $e->errorCode);
            self::assertNull($e->getPrevious());
        }
    }

    public function testThinkCacheStoreReportsWriteFailureOnRevoke(): void
    {
        $cache = $this->createMock(Cache::class);
        $cache->method('set')->willReturn(false);

        $store = new ThinkCacheTokenStore($cache, $this->createMock(AtomicClaimDriver::class));

        $this->expectException(JwtException::class);
        $this->expectExceptionCode(JwtErrorCode::CacheError->code());

        $store->revokeAccess('jti-5', 10);
    }

    public function testThinkCacheStoreReadsAccessMarkerThroughInjectedCache(): void
    {
        $cache = $this->createMock(Cache::class);
        $cache->expects(self::once())
            ->method('get')
            ->with('jwt:access:jti-10')
            ->willReturn(true);

        $store = new ThinkCacheTokenStore($cache, $this->createMock(AtomicClaimDriver::class));

        self::assertTrue($store->isAccessRevoked('jti-10'));
    }

    public function testThinkCacheStoreConvertsReadFailureToCacheError(): void
    {
        $cache = $this->createMock(Cache::class);
        $cache->method('get')->willThrowException(new \RuntimeException('cache down'));

        $store = new ThinkCacheTokenStore($cache, $this->createMock(AtomicClaimDriver::class));

        $this->expectException(JwtException::class);
        $this->expectExceptionCode(JwtErrorCode::CacheError->code());

        $store->isSessionRevoked('session-1');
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
        self::assertInstanceOf(JwtException::class, $context);
        self::assertSame(JwtErrorCode::TokenExpired, $context->errorCode);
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

    public function testThinkServiceDoesNotModifyResponseConfig(): void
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

        $responseConfig = $config->get('response', []);
        self::assertIsArray($responseConfig);
        self::assertSame(['ExistingEnum'], $responseConfig['enum'] ?? null);

        self::assertInstanceOf(JwtConfig::class, $app->make(JwtConfig::class));
        self::assertInstanceOf(Authenticate::class, $app->make(Authenticate::class));
    }

    public function testThinkServiceResolvesResultRendererWithThinkResponseBindings(): void
    {
        $app = new App();
        $config = new Config();
        $config->set([
            'jwt'           => $this->rawConfig(),
            'think_response' => ['enum' => [JwtErrorCode::class]],
        ]);
        $app->instance('config', $config);
        $app->instance('request', new Request());
        $app->instance(EnumI18n::class, new EnumI18n(new Lang($app), sys_get_temp_dir()));

        (new ThinkResponseService($app))->register();
        (new ThinkJwtService($app))->register();

        self::assertInstanceOf(ResultRenderer::class, $app->make(ResultRenderer::class));
    }

    public function testThinkServiceBindsSplitStoreContractsAndScheme(): void
    {
        $app = new App();
        $config = new Config();
        $config->set(['jwt' => $this->rawConfig(), 'response' => []]);
        $app->instance('config', $config);
        $app->instance('request', new Request());
        $app->instance('cache', $this->createMock(Cache::class));

        (new ThinkJwtService($app))->register();

        $access = $app->make(AccessRevocationStore::class);
        self::assertInstanceOf(ThinkCacheTokenStore::class, $access);
        self::assertSame($access, $app->make(RefreshReplayGuard::class));
        self::assertSame($access, $app->make(SessionRevocationStore::class));
        self::assertInstanceOf(PhpRedisAtomicClaimDriver::class, $app->make(AtomicClaimDriver::class));
        self::assertInstanceOf(AccessRefreshScheme::class, $app->make(TokenScheme::class));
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
        self::assertSame($publicKey, $config->keys->active->verificationKey);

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
        self::assertSame($publicKey, $config->keys->active->verificationKey);

        $manager = $this->managerForConfig($config, new MutableClock(1_700_000_000));
        $pair = $manager->issue('user-1');

        self::assertSame('user-1', $manager->verify($pair->accessToken)->subject);
    }

    public function testConfigRejectsMismatchedEdDsaKeyPair(): void
    {
        if (!extension_loaded('sodium')) {
            self::markTestSkipped('sodium extension is required for EdDSA.');
        }

        $keyPair = sodium_crypto_sign_keypair();
        $otherPair = sodium_crypto_sign_keypair();
        $secret = rtrim(strtr(base64_encode(sodium_crypto_sign_secretkey($keyPair)), '+/', '-_'), '=');
        $otherPublicKey = rtrim(strtr(base64_encode(sodium_crypto_sign_publickey($otherPair)), '+/', '-_'), '=');

        $raw = $this->rawConfig();
        /** @var array<string, array<string, string>> $keys */
        $keys = $raw['keys'];
        $keys['main'] = [
            'algorithm'  => 'EdDSA',
            'secret'     => $secret,
            'public_key' => $otherPublicKey,
        ];
        $raw['keys'] = $keys;

        $this->expectException(JwtException::class);
        $this->expectExceptionCode(JwtErrorCode::KeyInvalid->code());

        JwtConfig::fromArray($raw);
    }

    public function testConfigRejectsExcessiveLeeway(): void
    {
        $raw = $this->rawConfig();
        $raw['leeway'] = 3601;

        $this->expectException(JwtException::class);
        $this->expectExceptionCode(JwtErrorCode::ConfigInvalid->code());

        JwtConfig::fromArray($raw);
    }

    public function testSigningKeyDoesNotExposeSecretsInDebugInfo(): void
    {
        $key = $this->config()->keys->active;
        $debug = $key->__debugInfo();

        self::assertSame('***', $debug['secret']);
        self::assertStringNotContainsString(str_repeat('s', 32), var_export($debug, true));
    }

    private function accessOnlyManager(
        ?Clock $clock = null,
        ?InMemoryTokenStore $store = null,
    ): TokenManager {
        return $this->managerForConfig($this->accessOnlyConfig(), $clock, $store);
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

    private function labels(?EnumI18n $labels = null): EnumI18n
    {
        return $labels ?? new EnumI18n(new Lang(new App()), sys_get_temp_dir());
    }

    private function formatter(?ResponseConfig $config = null, ?EnumLabeler $labels = null): FormatterContract
    {
        $config  ??= ResponseConfig::fromArray(['enum' => JwtErrorCode::class]);
        $labels  ??= $this->labels();
        $context = new ResponseContext();
        $normalizer = new DataNormalizer($labels, $config, $context);

        return new ResponseFormatter(
            new MessageResolver($config, $labels, $context),
            $normalizer,
            new PaginationFormatter($normalizer),
        );
    }

    private function response(?ResponseConfig $config = null, ?EnumLabeler $labels = null): Response
    {
        $config ??= ResponseConfig::fromArray(['enum' => JwtErrorCode::class]);
        $app    = new App();
        $app->instance('request', new Request());

        return new Response(
            $this->formatter($config, $labels),
            new ResponseFactory($app, $config),
            $config,
        );
    }

    private function renderer(?ResponseConfig $config = null, ?EnumLabeler $labels = null): ResultRenderer
    {
        $config ??= ResponseConfig::fromArray(['enum' => JwtErrorCode::class]);
        $labels ??= $this->labels();

        return new ResultRenderer(
            $this->formatter($config, $labels),
            $this->response($config, $labels),
        );
    }

    private function cacheWithHandler(object $handler): Cache
    {
        $driver = $this->createMock(Driver::class);
        $driver->method('getCacheKey')->willReturnCallback(
            static fn (string $key): string => 'app:' . $key,
        );
        $driver->method('handler')->willReturn($handler);

        $cache = $this->createMock(Cache::class);
        $cache->method('store')->willReturn($driver);

        return $cache;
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

    private function scheme(
        JwtConfig $config,
        Clock $clock,
        IdGenerator $ids,
        TokenDecoder $decoder,
    ): TokenScheme {
        return match ($config->mode) {
            TokenMode::AccessOnly    => new AccessOnlyScheme($config, $clock, $ids, $decoder),
            TokenMode::AccessRefresh => new AccessRefreshScheme($config, $clock, $ids, $decoder),
        };
    }

    private function managerForConfig(
        JwtConfig $config,
        ?Clock $clock = null,
        ?InMemoryTokenStore $store = null,
        ?IdGenerator $ids = null,
    ): TokenManager {
        $clock ??= new MutableClock(1_700_000_000);
        $store ??= new InMemoryTokenStore($clock);
        $ids ??= new SequentialIdGenerator();
        $decoder = new TokenDecoder($config, new HeaderInspector(), $clock);

        return new TokenManager(
            $config,
            $clock,
            $this->scheme($config, $clock, $ids, $decoder),
            $store,
            $store,
            $store,
            $decoder,
        );
    }

    private function config(): JwtConfig
    {
        return JwtConfig::fromArray($this->rawConfig());
    }

    private function accessOnlyConfig(): JwtConfig
    {
        $raw = $this->rawConfig();
        $raw['token_mode'] = TokenMode::AccessOnly->value;

        return JwtConfig::fromArray($raw);
    }

    /**
     * @return array<string, JsonValue>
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
            'atomic_claim_driver'  => AtomicClaimDriverType::PhpRedis->value,
            'issuer'               => 'think-jwt',
            'audience'             => 'think-jwt-client',
        ];
    }
}
