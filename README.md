# think-jwt

面向 **PHP 8.4 + ThinkPHP 8.1** 的 JWT 认证扩展包。核心认证逻辑与 HTTP 渲染彻底解耦，只返回强类型 `Result` / `AuthContext`；服务全部无状态，可在 Think-Swoole 常驻内存环境中安全复用。

- 默认 `access_only`：单 Token + `jti` denylist 注销。
- 可选 `access_refresh`：短 Access Token + 独立 Refresh Token + 原子轮换检测。
- 显式校验 `alg` / `kid` / `typ` / `mode` / `iss` / `aud`，密钥环支持平滑轮换。
- 业务码 `JwtErrorCode` 同时是 `think-enum` 增强枚举与 `think-response` 描述枚举。
- PHP 8.4 属性钩子与不对称可见性保护配置与 DTO 状态；TypeScript 风格枚举与 `match` 贯穿领域层。

## 环境要求

| 依赖 | 版本 | 说明 |
| --- | --- | --- |
| PHP | `^8.4` | |
| topthink/framework | `^8.1` | |
| firebase/php-jwt | `^7.2` | 仅用于签发；验签由本包独立完成 |
| initearth/think-response | `^6.0` | 响应与异常渲染层 |
| initearth/think-enum | `^4.0` | 枚举与多语言底座 |

## 安装

```bash
composer require initearth/think-jwt
php think service:discover
php think vendor:publish
php think jwt:secret
```

`service:discover` 根据 `extra.think.services` 自动注册服务；`vendor:publish` 根据 `extra.think.config` 把默认配置发布为宿主的 `config/jwt.php`。`jwt:secret` 生成 32 字节 base64url 密钥，写入 `.env` 的 `JWT_SECRET`。

## 配置

发布后的 `config/jwt.php`：

```php
return [
    // 默认单 Token 模式；显式改为 access_refresh 才启用双 Token 刷新流程。
    'token_mode' => env('JWT_TOKEN_MODE', 'access_only'),

    // 当前使用的签名密钥 ID，必须存在于 keys 中。
    'active_key_id' => env('JWT_ACTIVE_KEY_ID', 'main'),

    // 密钥环。HS256 密钥至少 32 字节；可配置多个密钥用于轮换。
    'keys' => [
        'main' => [
            'algorithm' => 'HS256',
            'secret'    => env('JWT_SECRET', ''),
        ],
    ],

    // Access Token 有效期（秒）。
    'access_ttl' => 60 * 60,

    // Refresh Token 有效期（秒），仅 access_refresh 模式使用。
    'refresh_ttl' => 7 * 24 * 60 * 60,

    // 会话绝对上限（秒）；access_only 下用于限制注销标记的最大 TTL。
    'absolute_session_ttl' => 30 * 24 * 60 * 60,

    // 允许的时间偏移（秒），用于抵消服务器时钟误差。
    'leeway' => 30,

    // 刷新令牌重放标记的原子驱动，必须为 phpredis / predis / memcached 之一。
    'atomic_claim_driver' => env('JWT_ATOMIC_CLAIM_DRIVER', 'phpredis'),

    'issuer'   => env('JWT_ISSUER', 'think-jwt'),
    'audience' => env('JWT_AUDIENCE', 'think-jwt-client'),
];
```

约束：

- `token_mode` 只能是 `access_only` 或 `access_refresh`
- `access_only` 要求 `absolute_session_ttl >= access_ttl`
- `access_refresh` 要求 `refresh_ttl > access_ttl` 且 `absolute_session_ttl >= refresh_ttl`
- HS256 密钥至少 32 字节，签名与验签使用同一密钥
- RS256 的 `secret` 是至少 2048 位的 PEM 私钥，`public_key` 是对应 PEM 公钥
- EdDSA 需要 `ext-sodium`，`secret` 为 64 字节私钥，`public_key` 为 32 字节公钥（base64url 字符串）
- `active_key_id` 必须存在于 `keys`
- `atomic_claim_driver` 必须与 ThinkPHP 缓存后端匹配；不支持的驱动直接抛 `500104 CacheError`，不降级

配置在 `JwtConfig` 首次被容器解析时一次性校验，无全局状态。

## 使用

### 构造函数注入

```php
use Initearth\ThinkJwt\Adapter\ThinkResponse\ResultRenderer;
use Initearth\ThinkJwt\Application\JwtService;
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
        return $this->renderer->render($this->jwt->issue('user-1', ['user_id' => 12]));
    }

    public function verify(string $token): Response
    {
        return $this->renderer->render($this->jwt->verify($token));
    }

    public function refresh(string $token): Response
    {
        return $this->renderer->render($this->jwt->refresh($token));
    }

    public function revoke(string $token): Response
    {
        return $this->renderer->render($this->jwt->revoke($token));
    }
}
```

`issue()` 的 `data` 在 `access_only` 下包含 `access_token / session_id / subject / absolute_expires_at`，`access_refresh` 额外包含 `refresh_token`。`refresh()` 在 `access_only` 下返回 `401016 RefreshDisabled`。

### IDE 友好门面

```php
use Initearth\ThinkJwt\Adapter\Think\Facade\Jwt;

$issued = Jwt::issue('user-1', ['user_id' => 12]);
$verified = Jwt::verify($token);
$refreshed = Jwt::refresh($token);
$revoked = Jwt::revoke($token);
```

门面只委托容器中的 `JwtService`，不持有状态；PHPDoc 提供完整 `@method` 提示。所有方法都要求显式传入 token，Bearer 提取由中间件/控制器边界完成。

### Result 与 Claims

- `Result::$data` 为 `array<string, JsonValue>|null`；`$error` / `$context` 为 `?Throwable`；`$claims` 为 `?Claims`。
- `$result->successful` / `$result->failed` 是属性钩子，由业务码推导。
- `Claims` 暴露 `jwtId / sessionId / subject / issuedAt / notBefore / expiration / absoluteExpiresAt / issuer / audience / type / mode / data`，以及 `isAccess` / `isRefresh` 钩子。
- JWT 声明短名 `typ / mode / jti / sid / sub / ...` 只出现在 `Claims::toPayload()`。
- `$result->context` 只用于日志或调试，不参与响应渲染，也不应序列化进响应。

`ResultRenderer::toArray()` 可直接用于断言或自定义输出：

```php
$payload = $renderer->toArray($verified);
// [
//   'status' => 'success',
//   'code' => 200000,
//   'message' => '操作成功',
//   'data' => [...],
//   'error' => (object) [],
// ]
```

## 中间件

```php
// app/middleware.php
return [
    \Initearth\ThinkJwt\Adapter\Think\Middleware\Authenticate::class,
];
```

行为：

- 从当前 `Request` 的 `Authorization: Bearer <token>` 提取 Access Token。
- 校验失败抛出 `ResponsiveJwtException`，由 `think-response` 异常处理器统一渲染。
- 校验成功写入 `$request->auth`（业务数据）与 `$request->jwtClaims`（`Claims`）。

## 业务码

业务码为六位整数，前三位即 HTTP 状态码。`ResponseCode::status()` 返回 `Initearth\ThinkResponse\Enums\ResponseStatus`。

| 范围 | 含义 | `status()` | 输出 `status` |
| --- | --- | --- | --- |
| `200xxx` | 成功 | `ResponseStatus::Success` | `success` |
| `401xxx` | 认证失败 | `ResponseStatus::Error` | `error` |
| `500xxx` | 服务端异常 | `ResponseStatus::Fail` | `fail` |

主要错误码：

| code | 说明 |
| --- | --- |
| `200000` | 操作成功 |
| `200102` | 刷新令牌成功 |
| `200103` | 注销令牌成功 |
| `401001` | 令牌格式异常 |
| `401002` | 签名无效 |
| `401003` | 令牌尚未生效 |
| `401004` | 令牌载荷无效 |
| `401005` | 未提供令牌 |
| `401006` | 令牌已过期 |
| `401007` | 令牌已注销 |
| `401008` | 令牌声明不被接受 |
| `401009` | 令牌算法不被接受 |
| `401010` | 令牌密钥标识无效 |
| `401011` | 令牌类型不匹配 |
| `401012` | 会话已失效 |
| `401013` | 刷新令牌已被使用 |
| `401014` | 令牌签发者不被接受 |
| `401015` | 令牌受众不被接受 |
| `401016` | 当前令牌模式不支持刷新 |
| `401017` | 令牌模式不匹配 |
| `500100` | 令牌签发失败 |
| `500101` | JWT 密钥配置无效 |
| `500102` | JWT 服务端配置异常 |
| `500103` | 认证处理异常 |
| `500104` | 令牌存储异常 |

消息文案内置于 `JwtErrorCode::messages()`，并遵循 `think-enum` 的 `enums` 语言包键约定。应用可在语言包中覆盖：

```php
// lang/zh-cn/enums.php（需开启 ThinkPHP 的 allow_group）
return [
    'enums' => [
        \Initearth\ThinkJwt\Enums\JwtErrorCode::class . '.i:401006' => '登录状态已过期，请重新登录',
    ],
];
```

## 与 think-response / think-enum 的闭环

- `JwtErrorCode` 实现 `EnhancedEnum`、`DescribableEnum` 与 `DescribedEnum`，描述通过注入的 `EnumDescriptionResolver` 解析。
- 在 `config/response.php` 的 `enum` 中加入 `\Initearth\ThinkJwt\Enums\JwtErrorCode::class`，响应层即可读取 JWT 业务码消息。
- `ResultRenderer` 通过 `ArrayFormatter` 输出数组、通过 `Formatter` 输出 `JsonResponse`；schema、`http_status`、`strict_code` 与数据归一化由 `think-response` 控制。
- `ResponsiveJwtException` 未显式传消息时返回 `null`，让异常处理器按业务码解析消息。
- 消息优先级：显式消息 → `enums` 语言包 → `response.messages` → `JwtErrorCode` 内置文案 → `think-response` 默认消息。

## 架构

```text
src/Contracts             Clock、IdGenerator、Result、ResponseCode、TokenManager、存储契约
src/Config                JwtConfig、KeyRing、SigningKey（不对称可见性配置对象）
src/Enums                 Algorithm、TokenMode、TokenType、JwtErrorCode、AtomicClaimDriverType
src/Domain                HeaderInspector、TokenDecoder、TokenManager、Scheme/*（纯认证逻辑）
src/Infrastructure        SystemClock、RandomIdGenerator、ThinkCacheTokenStore、AtomicClaim/*
src/Application           JwtService（异常 → Result，无状态）
src/Adapter/Think         Service、Command、Facade、BearerTokenExtractor、Authenticate 中间件
src/Adapter/ThinkResponse ResultRenderer、ResponsiveJwtException
```

## PHP 8.4 / 常驻内存约定

- 配置对象、DTO 与 `Result` 使用 `public private(set)`；派生值通过属性钩子暴露：`$keyRing->active`、`$claims->isAccess`、`$auth->subject`、`$result->successful`、`$config->refreshEnabled`。
- `JwtConfig::$atomicClaimDriver` 为 `AtomicClaimDriverType` 枚举；驱动工厂只接受枚举，非法驱动在配置解析阶段失败。
- `TokenDecoder` 自行完成 HS256 / RS256 / EdDSA 验签与时间声明校验，不改写 `JWT::$leeway` / `JWT::$timestamp`，避免 firebase/php-jwt 静态状态在协程间污染。
- `JwtService`、`TokenDecoder`、`BearerTokenExtractor`、`Authenticate`、门面均不缓存请求级上下文。
- `InMemoryTokenStore` 仅用于测试与 CLI；生产使用 `ThinkCacheTokenStore`。

## 开发与 CI

```bash
composer test      # Pest
composer analyse   # PHPStan Level 9
```

CI 在 PHP 8.4 下运行 `composer validate --strict --no-check-publish`、PHPStan Level 9 与 Pest，并安装 `openssl` / `sodium`，以 `--fail-on-skipped` 避免关键算法分支被静默跳过。

测试覆盖配置校验、TokenMode 隔离、Scheme 策略、签发/验签、密钥轮换、类型隔离、刷新轮换与重放检测、注销、篡改签名、`alg` / `kid` 攻击、过期、issuer / audience、缓存 TTL、Result 渲染与状态映射、Bearer 提取、中间件、容器绑定与文档一致性。

## 示例

`examples/` 提供接入参考；实际发布的配置以 `composer.json` 中 `extra.think.config` 指向的 `config/config.php` 为准。

- `examples/config/jwt.php`
- `examples/controller/Auth.php`
- `examples/middleware/JwtAuth.php`
