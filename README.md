# think-jwt

面向 **PHP 8.4 + ThinkPHP 8.1** 的 JWT 认证包。全新架构，不保留旧版 API 与配置别名。

核心设计：

- 核心认证逻辑只返回强类型 `Result` / `AuthContext`，认证流程不感知 HTTP 响应细节。
- 业务码枚举 `JwtErrorCode` 同时是 `think-enum` 增强枚举与 `think-response` 描述枚举，消息由统一契约提供。
- 响应由 `think-response` 的 `Formatter` 渲染；固定五字段结构、`http_status` 策略与消息解析链全部生效。
- 默认认证模型为 **单 Token 模式**：`access_only` 只签发 Access Token，并通过 `jti` denylist 支持 logout。
- 可选的 `access_refresh` 模式采用 **短 Access Token + 独立 Refresh Token + 轮换检测**。
- 不做历史兼容：旧版本 token 一律无效，升级后客户端必须重新登录。
- 密钥环支持多密钥与平滑轮换，显式校验 `alg` / `kid`，不依赖异常消息文本。
- Claims 使用 `typ / mode / jti / sid / sub / iat / nbf / exp / abs / iss / aud / data` 声明。
- 签发流程由 `TokenScheme` 策略决定；刷新重放标记由显式选择的 `AtomicClaimDriver` 原子写入。

## 环境要求

| 依赖 | 版本 | 说明 |
| --- | --- | --- |
| PHP | `>=8.4` | |
| topthink/framework | `^8.1` | |
| firebase/php-jwt | `^7.2` | |
| initearth/think-response | `^4.0` | 响应与异常渲染层 |
| initearth/think-enum | `^3.2` | 枚举与多语言底座 |

## 安装

```bash
composer require initearth/think-jwt
```

包服务声明在 `extra.think.services`。升级后先刷新服务发现，再发布配置：

```bash
php think service:discover
php think vendor:publish
```

配置校验会在 JWT 服务首次被解析时执行，因此可以先用 `vendor:publish` 发布配置。首次使用前请在 `.env` 中设置 `JWT_SECRET`，至少 32 字节。

## 配置

```php
return [
    // 默认单 Token 模式；显式改为 access_refresh 才启用双 Token 刷新流程。
    'token_mode' => env('JWT_TOKEN_MODE', 'access_only'),

    'active_key_id' => env('JWT_ACTIVE_KEY_ID', 'main'),

    'keys' => [
        'main' => [
            'algorithm' => 'HS256',
            'secret'    => env('JWT_SECRET', ''),
        ],
        // 轮换时添加新密钥，并把 active_key_id 指向它
        // 'next' => [
        //     'algorithm'    => 'RS256',
        //     'secret'       => env('JWT_NEXT_PRIVATE_KEY', ''),
        //     'public_key'   => env('JWT_NEXT_PUBLIC_KEY', ''),
        // ],
    ],

    'access_ttl'           => 60 * 60,
    'refresh_ttl'          => 7 * 24 * 60 * 60,
    'absolute_session_ttl' => 30 * 24 * 60 * 60,
    'leeway'               => 30,

    // 刷新令牌重放标记的原子驱动：phpredis / predis / memcached。
    'atomic_claim_driver' => env('JWT_ATOMIC_CLAIM_DRIVER', 'phpredis'),

    'issuer'   => env('JWT_ISSUER', 'think-jwt'),
    'audience' => env('JWT_AUDIENCE', 'think-jwt-client'),
];
```

约束：

- `token_mode` 只能是 `access_only` 或 `access_refresh`，默认 `access_only`
- `access_only` 要求 `absolute_session_ttl >= access_ttl`
- `access_refresh` 要求 `refresh_ttl > access_ttl` 且 `absolute_session_ttl >= refresh_ttl`
- HS256 密钥至少 32 字节，签名与验签使用同一密钥
- RS256 的 `secret` 必须是至少 2048 位的 PEM 私钥，`public_key` 必须是对应 PEM 公钥
- EdDSA 需要 `ext-sodium`，`secret` 为 64 字节私钥，`public_key` 为 32 字节公钥（均使用 base64url 字符串）
- `active_key_id` 必须存在于 `keys`
- `atomic_claim_driver` 必须为 `phpredis` / `predis` / `memcached` 之一，并与 ThinkPHP 缓存后端匹配；不支持的驱动直接抛 `500104 CacheError`，不会降级
- `access_only` 的 logout 通过 `jti` denylist 实现；如需无状态模式，请在应用侧不要调用 `revoke()`

## 使用

所有应用方法返回 `Initearth\ThinkJwt\Contracts\Result`，不再返回数组、不再抛出给控制器处理。

`Result` 携带业务码、可选自定义消息、数据、错误和内部上下文。默认消息由响应层根据业务码解析。`ResultRenderer` 由容器注入 `think-response` 的 `Formatter`。

`verify()` 成功后，`Result::$claims` 是 `Claims` 对象，公开属性为 `jwtId / sessionId / subject / issuedAt / notBefore / expiration / absoluteExpiresAt / issuer / audience / type / mode / data`；JWT 声明短名 `typ / mode / jti / sid / sub / ...` 只在 `toPayload()` 返回值中出现。中间件会把 `Claims` 写入 `$request->jwtClaims`。`$result->context` 只用于日志或调试，不参与响应渲染，也不应被序列化进响应。

```php
use Initearth\ThinkJwt\Adapter\Think\Facade\Jwt;
use Initearth\ThinkJwt\Adapter\ThinkResponse\ResultRenderer;

$issued = Jwt::issue('user-1', ['user_id' => 12]);
// access_only:$issued->data 为 access_token / session_id / subject / absolute_expires_at
// access_refresh:$issued->data 额外包含 refresh_token

$verified = Jwt::verify();          // 未传 token 时从 Authorization: Bearer 提取
$revoked = Jwt::revoke();           // access_only 按 jti 注销；access_refresh 撤销整个会话

// 仅 access_refresh 模式可用；access_only 下返回 401016 RefreshDisabled。
$refreshed = Jwt::refresh();

$response = app(ResultRenderer::class)->render($verified);
```

升级说明：默认 `access_only` 后，旧版本签发的 token 因没有 `mode` 声明会被拒绝；依赖刷新流程的应用必须显式配置 `token_mode=access_refresh` 并重新登录。

`ResultRenderer::toArray()` 可直接用于断言或自定义输出：

```php
$payload = app(ResultRenderer::class)->toArray($verified);
// [
//   'status' => 'success',
//   'code' => 200000,
//   'message' => '操作成功',
//   'data' => [...],
//   'error' => (object) [],
// ]
```

## 中间件

注册：

```php
// app/middleware.php
return [
    \Initearth\ThinkJwt\Adapter\Think\Middleware\Authenticate::class,
];
```

中间件行为：

- 从 `Authorization: Bearer <token>` 提取 Access Token。
- 校验失败时抛出 `ResponsiveJwtException`，由 think-response 异常处理器统一渲染。
- 校验成功后写入 `$request->auth`，内容为认证用户的业务数据。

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

- 依赖链：`think-jwt` 同时依赖 `think-response` 与 `think-enum`，`think-response` 也依赖 `think-enum`，三者共享 PHP 8.4 / ThinkPHP 8.1 基线。
- 错误码：`ResponseCode` 基于 `DescribableEnum` 并约束 `BackedEnum`；`JwtErrorCode` 同时实现 `EnhancedEnum` 与 `DescribedEnum`，`status()` 返回 `ResponseStatus`，避免字符串状态漂移。
- 枚举登记：应用需在 `config/response.php` 的 `enum` 中加入 `\Initearth\ThinkJwt\Enums\JwtErrorCode::class`，响应层才会读取 JWT 业务码消息。
- 响应渲染：`ResultRenderer` 通过 `ArrayFormatter` 输出数组、通过 `Formatter` 输出 `JsonResponse`；固定 schema、`http_status`、`strict_code` 与数据归一化规则均由 `think-response` 控制。
- 异常渲染：`ResponsiveJwtException` 在未显式传消息时返回 `null`，让 `think-response` 异常处理器按业务码解析消息；`401xxx` / `500xxx` 均通过其码值校验。
- 消息优先级：显式消息 → `enums` 语言包 → `response.messages` → `JwtErrorCode` 内置文案 → `think-response` 默认消息。

## 架构

```text
src/Contracts        Clock、IdGenerator、Result、ResponseCode、TokenManager、AccessRevocationStore、RefreshReplayGuard、SessionRevocationStore、AtomicClaimDriver
src/Config           JwtConfig、KeyRing、SigningKey（只读配置对象）
src/Enums            Algorithm、TokenMode、TokenType、JwtErrorCode、AtomicClaimDriverType
src/Domain           HeaderInspector、TokenDecoder、TokenManager、Scheme/TokenScheme 与两种策略（纯认证逻辑）
src/Infrastructure   SystemClock、RandomIdGenerator、InMemoryTokenStore、ThinkCacheTokenStore、AtomicClaim/*
src/Application      JwtService（异常 → Result）
src/Adapter/Think    Service、Facade、BearerTokenExtractor、Authenticate 中间件
src/Adapter/ThinkResponse  ResultRenderer、ResponsiveJwtException
```

## 测试

```bash
composer test
composer analyse
```

测试场景清单：配置校验、TokenMode 隔离、Scheme 策略、签发/验签、密钥轮换、类型隔离、刷新轮换与重放检测、注销、篡改签名、`alg`/`kid` 攻击、过期、issuer/audience、缓存 TTL、Result 渲染与状态映射、Bearer 提取、中间件、翻译 provider、配置示例一致性、README 错误码表一致性。并发刷新检测通过显式 AtomicClaimDriver 替身验证；真实驱动的并发行为取决于所选缓存后端。

CI 会在安装 `openssl`/`sodium` 后以 `--fail-on-skipped` 运行测试，避免关键算法分支被静默跳过。

## 示例

`examples/` 仅作接入参考；实际发布的配置以 `composer.json` 中 `extra.think.config` 指向的 `config/config.php` 为准。

- `examples/config/jwt.php`
- `examples/controller/Auth.php`
- `examples/middleware/JwtAuth.php`
