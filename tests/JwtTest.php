<?php

declare(strict_types=1);

namespace tests;

use Firebase\JWT\JWT;
use Initearth\ThinkResponse\Contracts\Formatter as FormatterContract;
use Initearth\ThinkResponse\Contracts\ResponsiveException;
use Initearth\ThinkResponse\Support\Formatter;
use PHPUnit\Framework\TestCase;
use think\Container;
use think\Enums\JwtErrorCode;
use think\Exception\JwtException;

final class JwtTest extends TestCase
{
    private const string SECRET = 'test-secret-with-at-least-32-bytes';

    protected function tearDown(): void
    {
        unset($_SERVER['HTTP_AUTHORIZATION'], $_SERVER['REDIRECT_HTTP_AUTHORIZATION']);
    }

    public function testGetTokenAndParseRoundTrip(): void
    {
        $jwt = $this->jwt();

        $token = $jwt->getToken(['user_id' => 12]);
        $this->assertCount(3, explode('.', $token));

        $full = $jwt->Parse($token, 1);
        $this->assertSame(12, $full['data']['user_id']);
        $this->assertArrayHasKey('jwt_ide', $full);
        $this->assertArrayHasKey('nbf', $full);
        $this->assertArrayHasKey('exp', $full);
        $this->assertSame(604800, $full['exp'] - $full['nbf']);
        $this->assertSame(['user_id' => 12], $jwt->Parse($token));
    }

    public function testTamperedSignatureThrowsSignatureInvalidCode(): void
    {
        $jwt = $this->jwt();
        $parts = explode('.', $jwt->getToken(['user_id' => 1]));
        $parts[2][0] = $parts[2][0] === 'A' ? 'B' : 'A';
        $tampered = implode('.', $parts);

        try {
            $jwt->Parse($tampered);
            $this->fail('篡改签名后应抛出异常');
        } catch (\Exception $e) {
            $this->assertSame(JwtErrorCode::SignatureInvalid->value, $e->getCode());
            $this->assertStringContainsString('签名无效', $e->getMessage());
        }
    }

    public function testExpiredTokenThrowsExpireLongCode(): void
    {
        $jwt = $this->jwt();
        $token = $this->sign([
            'nbf'     => time() - 1000,
            'exp'     => time() - 10,
            'jwt_ide' => 'expired-id',
            'data'    => ['user_id' => 1],
        ]);

        try {
            $jwt->Parse($token);
            $this->fail('已过期令牌应抛出异常');
        } catch (\Exception $e) {
            $this->assertSame(JwtErrorCode::TokenExpired->value, $e->getCode());
            $this->assertStringContainsString('令牌已过期', $e->getMessage());
        }
    }

    public function testBeforeValidTokenThrowsNotYetValidCode(): void
    {
        $jwt = $this->jwt();
        $token = $this->sign([
            'nbf'     => time() + 3600,
            'exp'     => time() + 7200,
            'jwt_ide' => 'future-id',
            'data'    => ['user_id' => 1],
        ]);

        try {
            $jwt->Parse($token);
            $this->fail('尚未生效的令牌应抛出异常');
        } catch (\Exception $e) {
            $this->assertSame(JwtErrorCode::TokenNotYetValid->value, $e->getCode());
            $this->assertStringContainsString('令牌尚未生效', $e->getMessage());
        }
    }

    public function testJwtExceptionExposesUnifiedResponseCode(): void
    {
        $exception = new JwtException(JwtErrorCode::TokenExpired);

        self::assertInstanceOf(ResponsiveException::class, $exception);
        self::assertSame(401007, $exception->responseCode());
        self::assertSame(JwtErrorCode::TokenExpired->value, $exception->getCode());
        self::assertSame('令牌已过期', $exception->responseMessage());
    }

    public function testCheckUsesRefreshThreshold(): void
    {
        $jwt = $this->jwt(60);
        $token = $this->sign([
            'nbf'     => time() - 120,
            'exp'     => time() + 3600,
            'jwt_ide' => 'old-id',
            'data'    => ['user_id' => 1],
        ]);

        $res = $jwt->Check($token);
        $this->assertSame(['status', 'code', 'message', 'data', 'error'], array_keys($res));
        $this->assertSame('error', $res['status']);
        $this->assertSame(401006, $res['code']);
        $this->assertSame('令牌需要刷新', $res['message']);
        $this->assertEquals((object) [], $res['error']);

        $fresh = $jwt->getToken(['user_id' => 2]);
        $this->assertSame(200000, $jwt->Check($fresh)['code']);
    }

    public function testCheckReturnsErrorCodeForMissingToken(): void
    {
        $res = $this->jwt()->Check('');
        $this->assertSame(401005, $res['code']);
        $this->assertSame('未提供令牌', $res['message']);
        $this->assertEquals((object) [], $res['error']);
    }

    public function testCheckReturnsErrorCodeForMalformedToken(): void
    {
        $res = $this->jwt()->Check('not-a-token');
        $this->assertSame(401001, $res['code']);
    }

    public function testRefreshAndLogoutBlacklistOldToken(): void
    {
        $jwt = $this->jwt();
        $token = $jwt->getToken(['user_id' => 7]);
        $jwtId = $jwt->Parse($token, 1)['jwt_ide'];

        $res = $jwt->Refresh($token);
        $this->assertSame(['status', 'code', 'message', 'data', 'error'], array_keys($res));
        $this->assertSame(200102, $res['code']);
        $this->assertSame('刷新令牌成功', $res['message']);
        $this->assertNotSame($token, $res['data']);
        $this->assertSame(['user_id' => 7], $jwt->Parse($res['data']));
        $this->assertSame(['jwt:blacklist:' . $jwtId => 604800], $jwt->blacklist);

        try {
            $jwt->Parse($token);
            $this->fail('刷新后的旧令牌应进入黑名单');
        } catch (\Exception $e) {
            $this->assertSame(JwtErrorCode::TokenLogout->value, $e->getCode());
        }

        $logout = $jwt->Logout($res['data']);
        $this->assertSame(['status', 'code', 'message', 'data', 'error'], array_keys($logout));
        $this->assertSame(200103, $logout['code']);
        $this->assertSame('注销令牌成功', $logout['message']);
        try {
            $jwt->Parse($res['data']);
            $this->fail('注销后的令牌应进入黑名单');
        } catch (\Exception $e) {
            $this->assertSame(JwtErrorCode::TokenLogout->value, $e->getCode());
        }
    }

    public function testGetRequestHeadersStrictlyParsesBearer(): void
    {
        $jwt = $this->jwt();

        $_SERVER['HTTP_AUTHORIZATION'] = 'bearer abc.def.ghi';
        $this->assertSame('abc.def.ghi', $jwt->getRequestHeaders());

        $_SERVER['HTTP_AUTHORIZATION'] = 'Basic abc.def.ghi';
        $this->assertSame('', $jwt->getRequestHeaders());

        unset($_SERVER['HTTP_AUTHORIZATION']);
        $_SERVER['REDIRECT_HTTP_AUTHORIZATION'] = 'Bearer redirected.token.value';
        $this->assertSame('redirected.token.value', $jwt->getRequestHeaders());
    }

    public function testGetRequestTokenUsesRequestAndFallbackHeaders(): void
    {
        $jwt = $this->jwt();

        $request = new FakeRequest(['authorization' => 'Bearer direct.token.value']);
        $this->assertSame('direct.token.value', $jwt->getRequestToken($request));

        $request = new FakeRequest(['HTTP_AUTHORIZATION' => 'Bearer fallback.token.value']);
        $this->assertSame('fallback.token.value', $jwt->getRequestToken($request));
    }

    public function testGetClientTokenReadsHeaderOnly(): void
    {
        $jwt = $this->jwt();

        $this->assertSame('', $jwt->getClientToken());
        $this->assertSame('', $jwt->getRequestToken(new FakeRequest([])));

        $_SERVER['HTTP_AUTHORIZATION'] = 'Bearer header-token';
        $this->assertSame('header-token', $jwt->getClientToken());
        $this->assertSame('header-token', $jwt->getRequestHeaders());

        unset($_SERVER['HTTP_AUTHORIZATION']);
        $this->assertSame('', $jwt->getClientToken());
    }

    public function testParseRejectsPayloadWithoutRequiredFields(): void
    {
        $jwt = $this->jwt();
        $token = $this->sign([
            'nbf'  => time(),
            'exp'  => time() + 3600,
            'data' => ['user_id' => 1],
        ]);

        try {
            $jwt->Parse($token);
            $this->fail('缺少 jwt_ide 的令牌应被拒绝');
        } catch (\Exception $e) {
            $this->assertSame(JwtErrorCode::PayloadInvalid->value, $e->getCode());
            $this->assertStringContainsString('必要字段', $e->getMessage());
        }
    }

    public function testParseRejectsPayloadWithInvalidClaimTypes(): void
    {
        $jwt = $this->jwt();
        $base = [
            'nbf'     => time(),
            'exp'     => time() + 3600,
            'jwt_ide' => 'valid-id',
            'data'    => ['user_id' => 1],
        ];

        $cases = [
            '缺少 nbf'   => array_diff_key($base, ['nbf' => null]),
            '缺少 exp'   => array_diff_key($base, ['exp' => null]),
            '缺少 data'  => array_diff_key($base, ['data' => null]),
            'nbf 类型错误' => array_merge($base, ['nbf' => (string) $base['nbf']]),
            'exp 类型错误' => array_merge($base, ['exp' => (string) $base['exp']]),
            'jwt_ide 含非法字符' => array_merge($base, ['jwt_ide' => 'bad id!']),
        ];

        foreach ($cases as $name => $payload) {
            try {
                $jwt->Parse($this->sign($payload));
                $this->fail($name . ' 应被拒绝');
            } catch (JwtException $e) {
                $this->assertSame(JwtErrorCode::PayloadInvalid->value, $e->getCode(), $name);
            }
        }
    }

    public function testRandomAndObjectToArrayHandleEdgeCases(): void
    {
        $jwt = $this->jwt();

        $this->assertMatchesRegularExpression('/^[0-9a-f]{16}$/', $jwt->Random());
        $this->assertSame([], $jwt->objectToArray(new \stdClass()));
        $this->assertSame(['a' => ['b' => 1]], $jwt->objectToArray(json_decode('{"a":{"b":1}}')));
    }

    public function testMissingSecretThrowsAtConstruction(): void
    {
        try {
            new TestableJwt(['secret' => '']);
            $this->fail('空密钥应在构造时抛出异常');
        } catch (\Exception $e) {
            $this->assertSame(JwtErrorCode::SecretMissing->value, $e->getCode());
        }
    }

    public function testTooShortSecretThrowsAtConstruction(): void
    {
        try {
            new TestableJwt(['secret' => 'too-short']);
            $this->fail('过短密钥应在构造时抛出异常');
        } catch (JwtException $e) {
            $this->assertSame(JwtErrorCode::SecretTooShort->value, $e->getCode());
            $this->assertStringContainsString('至少 32 字节', $e->getMessage());
        }
    }

    public function testInvalidTimeConfigThrowsAtConstruction(): void
    {
        try {
            new TestableJwt(['secret' => self::SECRET, 'ttl' => 100, 'refresh_threshold' => 100]);
            $this->fail('刷新阈值不小于有效期时应抛出异常');
        } catch (JwtException $e) {
            $this->assertSame(JwtErrorCode::DomainConfigError->value, $e->getCode());
        }
    }

    public function testDefaultAndLegacyTimeConfig(): void
    {
        $jwt = new TestableJwt(['secret' => self::SECRET]);
        $full = $jwt->Parse($jwt->getToken(), 1);
        $this->assertSame(604800, $full['exp'] - $full['nbf']);

        $legacy = new TestableJwt(['secret' => self::SECRET, 'exp' => 120, 'refresh' => 600]);
        $full = $legacy->Parse($legacy->getToken(), 1);
        $this->assertSame(600, $full['exp'] - $full['nbf']);

        $old = $this->sign([
            'nbf'     => time() - 200,
            'exp'     => time() + 300,
            'jwt_ide' => 'legacy-id',
            'data'    => [],
        ]);
        $this->assertSame(401006, $legacy->Check($old)['code']);
    }

    public function testUnexpectedErrorDoesNotLeakMessage(): void
    {
        $jwt = new class(['secret' => self::SECRET]) extends TestableJwt {
            public function Parse(string $token = '', int $type = 0): mixed
            {
                throw new \RuntimeException('internal database password');
            }
        };

        $res = $jwt->Check('anything');
        $this->assertSame(500103, $res['code']);
        $this->assertSame('认证处理异常', $res['message']);
        $this->assertStringNotContainsString('password', $res['message']);
    }

    public function testContainerFormatterDoesNotChangeResponseContract(): void
    {
        $container = Container::getInstance();
        $previous = $container->bound(FormatterContract::class)
            ? $container->make(FormatterContract::class)
            : null;

        try {
            $container->instance(FormatterContract::class, new Formatter([
                'fields' => ['code' => ['show' => false]],
            ]));

            $res = $this->jwt()->Check('');
            $this->assertArrayHasKey('code', $res);
            $this->assertSame(401005, $res['code']);
        } finally {
            $container->instance(FormatterContract::class, $previous);
        }
    }

    public function testGetClientTokenFallsBackToContainerRequest(): void
    {
        $container = Container::getInstance();
        $previous = $container->bound('request') ? $container->make('request') : null;

        try {
            $container->instance('request', new FakeRequest([
                'authorization' => 'Bearer container.token.value',
            ]));

            $this->assertSame('container.token.value', $this->jwt()->getClientToken());
        } finally {
            $container->instance('request', $previous);
        }
    }

    public function testCacheFailureReturnsCacheErrorCode(): void
    {
        $jwt = new class(['secret' => self::SECRET]) extends TestableJwt {
            protected function cacheGet(string $key): mixed
            {
                throw new \RuntimeException('redis down');
            }

            protected function cachePut(string $key, mixed $value, int $ttl): void
            {
                throw new \RuntimeException('redis down');
            }
        };

        $res = $jwt->Check($jwt->getToken());
        $this->assertSame(500105, $res['code']);
        $this->assertSame('黑名单缓存异常', $res['message']);
    }

    public function testNonArrayConfigThrowsDomainConfigError(): void
    {
        try {
            new TestableJwt('bad-config');
            $this->fail('非数组配置应抛出异常');
        } catch (JwtException $e) {
            $this->assertSame(JwtErrorCode::DomainConfigError->value, $e->getCode());
        }
    }

    public function testInvalidSecretTypeThrowsDomainConfigError(): void
    {
        try {
            new TestableJwt(['secret' => ['array']]);
            $this->fail('非字符串密钥应抛出异常');
        } catch (JwtException $e) {
            $this->assertSame(JwtErrorCode::DomainConfigError->value, $e->getCode());
        }
    }

    public function testAlgorithmMismatchReturnsAlgorithmCode(): void
    {
        $jwt   = $this->jwt();
        $parts = explode('.', JWT::encode([
            'nbf'     => time(),
            'exp'     => time() + 3600,
            'jwt_ide' => 'algorithm-id',
            'data'    => ['user_id' => 1],
        ], self::SECRET, 'HS256'));

        $header        = json_decode(base64_decode(strtr($parts[0], '-_', '+/')), true);
        $header['alg'] = 'HS512';
        $parts[0]      = rtrim(strtr(base64_encode((string) json_encode($header)), '+/', '-_'), '=');
        $token         = implode('.', $parts);

        try {
            $jwt->Parse($token);
            $this->fail('算法不匹配应抛出异常');
        } catch (JwtException $e) {
            $this->assertSame(JwtErrorCode::TokenAlgorithmInvalid->value, $e->getCode());
        }
    }

    public function testKeyIdErrorMapsToKeyIdCode(): void
    {
        $jwt = new class(['secret' => self::SECRET]) extends TestableJwt {
            public function classify(\Throwable $e): JwtException
            {
                return $this->decodeError(JwtErrorCode::InvalidToken, $e);
            }
        };

        $e = $jwt->classify(new \UnexpectedValueException('"kid" invalid, unable to lookup correct key'));
        $this->assertSame(JwtErrorCode::TokenKeyIdInvalid->value, $e->getCode());
    }

    private function jwt(int $refreshThreshold = 36000, int $ttl = 604800): TestableJwt
    {
        return new TestableJwt([
            'secret'            => self::SECRET,
            'refresh_threshold' => $refreshThreshold,
            'ttl'               => $ttl,
        ]);
    }

    private function sign(array $payload): string
    {
        return JWT::encode($payload, self::SECRET, 'HS256');
    }
}
