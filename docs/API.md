# API

## JwtService

`JwtService` 是应用层入口，只依赖 `TokenManager`，不感知 HTTP 请求、容器或全局状态。所有方法都返回 `Result`，业务异常会被转换为失败结果。

| 方法 | 返回 | 说明 |
| --- | --- | --- |
| `issue(string $subject, array $data = []): Result` | `Result` | 签发令牌；成功后 `data` 为 `TokenPair::toArray()` |
| `verify(string $token): Result` | `Result` | 校验 Access Token；成功后写入 `claims` |
| `refresh(string $token): Result` | `Result` | 轮换 Refresh Token；仅 `access_refresh` 模式可用 |
| `revoke(string $token): Result` | `Result` | 注销令牌；返回 `200103 TokenLoggedOut` |

```php
use Initearth\ThinkJwt\application\JwtService;

final class Auth
{
    public function __construct(private JwtService $jwt)
    {
    }

    public function login(): array
    {
        return $this->jwt->issue('user-1', ['user_id' => 12])->data ?? [];
    }
}
```

`issue()` 的 `data` 固定包含 `access_token`、`session_id`、`subject`、`absolute_expires_at`；`access_refresh` 模式额外包含 `refresh_token`。

## 门面

门面只做委托，实际实现仍由容器注入。

```php
use Initearth\ThinkJwt\adapter\think\facade\Jwt;

$issued    = Jwt::issue('user-1', ['user_id' => 12]);
$verified  = Jwt::verify($token);
$refreshed = Jwt::refresh($token);
$revoked   = Jwt::revoke($token);
```

## Result

`Result` 是不可变对象，字段通过 `private(set)` 暴露为只读属性。

| 属性 / 方法 | 类型 | 说明 |
| --- | --- | --- |
| `$code` | `ResponseCode` | 业务码枚举 |
| `$message` | `string` | 显式消息；为空时由渲染层解析 |
| `$data` | `?array` | 成功数据，`array<string, JsonValue>` |
| `$error` | `?Throwable` | 面向响应渲染的错误 |
| `$context` | `?Throwable` | 仅用于日志/调试，不参与渲染 |
| `$claims` | `?Claims` | 校验成功后的令牌声明 |
| `$successful` | `bool` | 属性钩子，等价于 `$code->isSuccess()` |
| `$failed` | `bool` | 属性钩子，等价于 `!$successful` |
| `failureReason()` | `?Throwable` | 日志用：优先取 `$context`，其次 `$error` |

> 不要把 `$context` 序列化进响应，它可能包含内部异常细节。

## 控制器渲染

```php
use Initearth\ThinkJwt\adapter\thinkresponse\ResultRenderer;
use Initearth\ThinkJwt\application\JwtService;
use think\Response;

final class Auth
{
    public function __construct(
        private JwtService $jwt,
        private ResultRenderer $renderer,
    ) {
    }

    public function issue(): Response
    {
        return $this->renderer->render(
            $this->jwt->issue('user-1', ['user_id' => 12])
        );
    }

    public function verify(string $token): Response
    {
        return $this->renderer->render($this->jwt->verify($token));
    }
}
```

`ResultRenderer` 的构造函数接收 `think-response` 的 `Formatter` 与 `Response`，容器会自动解析：

```php
public function __construct(
    private FormatterContract $formatter,
    private Response $response,
) {
}
```

- `render(Result): JsonResponse` — 按业务码状态分派 `success()` / `error()` / `fail()`
- `toArray(Result): array` — 返回五字段结构 `status / code / message / data / error`

## 中间件

```php
// app/middleware.php
return [
    \Initearth\ThinkJwt\adapter\think\middleware\Authenticate::class,
];
```

校验成功后：

```php
$request->auth;       // array<string, JsonValue>|null
$request->jwtClaims;  // Initearth\ThinkJwt\valueobject\Claims
```

`Claims` 常用属性：`subject`、`type`、`mode`、`jwtId`、`sessionId`、`issuedAt`、`notBefore`、`expiration`、`absoluteExpiresAt`、`issuer`、`audience`、`data`，以及属性钩子 `isAccess` / `isRefresh`。

## 异常

`ResponsiveJwtException` 实现 `think-response` 的 `ResponsiveException`：

```php
use Initearth\ThinkJwt\adapter\thinkresponse\ResponsiveJwtException;
use Initearth\ThinkJwt\enum\JwtErrorCode;

throw ResponsiveJwtException::fromCode(JwtErrorCode::TokenExpired);
```

- `responseCode(): int` — 返回六位业务码
- `responseMessage(): ?string` — 显式消息，未设置时返回 `null`

## 扩展点

所有服务都通过容器契约绑定，可在应用的 `Service::register()` 中覆盖。

| 契约 | 默认实现 | 用途 |
| --- | --- | --- |
| `contract\Clock` | `infrastructure\SystemClock` | 时间源 |
| `contract\IdGenerator` | `infrastructure\RandomIdGenerator` | `jti` / `sid` 生成 |
| `contract\AtomicClaimDriver` | `infrastructure\atomicclaim\*` | 刷新重放原子标记 |
| `contract\AccessRevocationStore` | `infrastructure\ThinkCacheTokenStore` | Access Token 注销标记 |
| `contract\SessionRevocationStore` | `infrastructure\ThinkCacheTokenStore` | 会话注销状态 |
| `contract\RefreshReplayGuard` | `infrastructure\ThinkCacheTokenStore` | 刷新重放保护 |
| `contract\TokenExtractor` | `adapter\think\BearerTokenExtractor` | Bearer Token 提取 |

自定义失败响应可替换 `ResultRenderer`，或自行实现 `think-response` 的格式化契约。
