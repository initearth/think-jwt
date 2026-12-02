<?php

declare(strict_types=1);

namespace Tests;

use Firebase\JWT\JWT;
use Initearth\ThinkEnum\Support\Contracts\DescribableEnum;
use Initearth\ThinkEnum\Support\Contracts\EnhancedEnum;
use Initearth\ThinkResponse\Contracts\DescribedEnum;
use Initearth\ThinkResponse\Contracts\Formatter;
use Initearth\ThinkResponse\Contracts\ResponsiveException;
use Initearth\ThinkResponse\Enums\ResponseStatus;
use Initearth\ThinkResponse\Support\Formatter as ResponseFormatter;
use Initearth\ThinkResponse\Value\ResponseConfig;
use Initearth\ThinkJwt\Adapter\Think\BearerTokenExtractor;
use Initearth\ThinkJwt\Adapter\Think\Middleware\Authenticate;
use Initearth\ThinkJwt\Adapter\ThinkResponse\ResponsiveJwtException;
use Initearth\ThinkJwt\Adapter\ThinkResponse\ResultRenderer;
use Initearth\ThinkJwt\Application\JwtService;
use Initearth\ThinkJwt\Config\JwtConfig;
use Initearth\ThinkJwt\Contracts\Clock;
use Initearth\ThinkJwt\Contracts\IdGenerator;
use Initearth\ThinkJwt\Domain\HeaderInspector;
use Initearth\ThinkJwt\Domain\TokenDecoder;
use Initearth\ThinkJwt\Domain\TokenManager;
use Initearth\ThinkJwt\Enums\JwtErrorCode;
use Initearth\ThinkJwt\Exception\JwtException;
use Initearth\ThinkJwt\Infrastructure\InMemoryTokenStore;
use PHPUnit\Framework\TestCase;
use think\Request;

final class JwtTest extends TestCase
{
    private const string SECRET = '0123456789abcdef0123456789abcdef';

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

    public function testErrorCodeImplementsSharedEnumAndDescriptionContracts(): void
    {
        self::assertInstanceOf(DescribableEnum::class, JwtErrorCode::TokenExpired);
        self::assertInstanceOf(EnhancedEnum::class, JwtErrorCode::TokenExpired);
        self::assertInstanceOf(DescribedEnum::class, JwtErrorCode::TokenExpired);
        self::assertSame(JwtErrorCode::TokenExpired, JwtErrorCode::fromValue(401006));
        self::assertSame('令牌已过期', JwtErrorCode::TokenExpired->description());
        self::assertSame('令牌已过期', JwtErrorCode::TokenExpired->responseDescription());
    }

    public function testConfigIsBuiltFromTypedConfiguration(): void
    {
        $config = $this->config();

        self::assertSame('main', $config->keys->activeId);
        self::assertSame(900, $config->accessTtl);
        self::assertSame(604800, $config->refreshTtl);
        self::assertSame(2592000, $config->absoluteSessionTtl);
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

    public function testIssueAndVerifyRoundTrip(): void
    {
        $manager = $this->manager();
        $pair = $manager->issue('user-1', ['user_id' => 12]);

        $context = $manager->verify($pair->accessToken);

        self::assertSame('user-1', $context->subject());
        self::assertSame(['user_id' => 12], $context->data);
        self::assertSame($pair->sessionId, $context->claims->sessionId);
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

        $manager->verify($pair->refreshToken);
    }

    public function testRefreshRotatesRefreshTokenAndKeepsSession(): void
    {
        $manager = $this->manager();
        $first = $manager->issue('user-1', ['role' => 'admin']);
        $second = $manager->refresh($first->refreshToken);

        self::assertNotSame($first->refreshToken, $second->refreshToken);
        self::assertSame($first->sessionId, $second->sessionId);
        self::assertSame($first->absoluteExpiresAt, $second->absoluteExpiresAt);
        self::assertSame(['role' => 'admin'], $manager->verify($second->accessToken)->data);
    }

    public function testRefreshReuseRevokesSession(): void
    {
        $manager = $this->manager();
        $pair = $manager->issue('user-1');
        $manager->refresh($pair->refreshToken);

        try {
            $manager->refresh($pair->refreshToken);
            self::fail('重复使用的刷新令牌必须被拒绝');
        } catch (JwtException $e) {
            self::assertSame(JwtErrorCode::RefreshTokenReused, $e->errorCode);
        }

        $this->expectException(JwtException::class);
        $this->expectExceptionCode(JwtErrorCode::SessionRevoked->code());

        $manager->verify($pair->accessToken);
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

    public function testMiddlewareInjectsAuthenticatedData(): void
    {
        $manager = $this->manager();
        $service = new JwtService($manager);
        $pair = $manager->issue('user-1', ['user_id' => 12]);
        $request = $this->request('Bearer ' . $pair->accessToken);

        $result = (new Authenticate($service))->handle(
            $request,
            static fn (Request $nextRequest): Request => $nextRequest,
        );

        self::assertSame($request, $result);
        self::assertSame(['user_id' => 12], $request->__get('auth'));
    }

    public function testMiddlewareRejectsMissingToken(): void
    {
        $request = $this->request();

        $this->expectException(ResponsiveJwtException::class);
        $this->expectExceptionCode(JwtErrorCode::TokenMissing->code());

        (new Authenticate($this->service()))->handle(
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

    private function manager(?Clock $clock = null, ?InMemoryTokenStore $store = null, string $issuer = 'think-jwt'): TokenManager
    {
        $clock ??= new MutableClock(1_700_000_000);
        $store ??= new InMemoryTokenStore($clock);
        $raw = $this->rawConfig();
        $raw['issuer'] = $issuer;
        $config = JwtConfig::fromArray($raw);

        return new TokenManager(
            $config,
            $clock,
            new SequentialIdGenerator(),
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

final class MutableClock implements Clock
{
    public function __construct(public int $time)
    {
    }

    public function now(): int
    {
        return $this->time;
    }
}

final class SequentialIdGenerator implements IdGenerator
{
    private int $counter = 0;

    public function generate(): string
    {
        return str_pad((string) ++$this->counter, 32, '0', STR_PAD_LEFT);
    }
}
