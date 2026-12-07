# think-jwt

**安装不等于启用。** 本包不会自动挂载中间件、注册事件监听或改写用户配置；所有认证入口都需要你显式接入。

面向 PHP >= 8.4 与 ThinkPHP 8.1 的 JWT 认证扩展包。核心认证逻辑与 HTTP 渲染彻底解耦，只返回强类型 `Result` / `AuthContext`；服务全部无状态，可在 Think-Swoole 常驻内存环境中安全复用。

- 无状态验签：自行完成 HS256 / RS256 / EdDSA 校验，不改写 `firebase/php-jwt` 的静态状态。
- 两种模式：`access_only`（单 Token + `jti` 注销标记）与 `access_refresh`（短 Access Token + 独立 Refresh Token + 原子轮换检测）。
- 显式校验 `alg` / `kid` / `typ` / `mode` / `iss` / `aud`，密钥环支持平滑轮换。
- 内置默认配置：不发布配置文件也能运行，只需提供 `JWT_SECRET` 环境变量。
- 强类型契约：`Result` / `AuthContext` / `Claims` 全部不可变，响应渲染由 `think-response` 负责。

## 环境要求

| 依赖 | 版本 | 说明 |
| --- | --- | --- |
| PHP | >= 8.4 | |
| topthink/framework | >= 8.1 | |
| firebase/php-jwt | ^7.2 | 仅用于签发；验签由本包独立完成 |
| ext-mbstring | * | 枚举文案大小写转换所需 |
| initearth/think-response | ^9.0 | 响应与异常渲染层 |
| initearth/think-enums | ^2.0 | 枚举与多语言底座 |

## 安装

```bash
composer require initearth/think-jwt
php think service:discover
php think jwt:secret
```

`jwt:secret` 会把 32 字节 base64url 密钥**打印到标准输出**，请自行写入 `.env` 的 `JWT_SECRET`：

```dotenv
[JWT]
JWT_SECRET = <上面生成的密钥>
```

`service:discover` 根据 `extra.think.services` 自动注册服务。

## 启用指引

安装后按需开启以下能力，包不会自动替你开启：

1. **密钥**：运行 `jwt:secret` 并配置 `JWT_SECRET`（必需）。
2. **中间件**：在 `app/middleware.php` 手动挂载 `Authenticate`，才会从请求中读取 Bearer Token。
3. **异常渲染**：把 `\Initearth\ThinkJwt\enum\JwtErrorCode::class` 加入 `config/response.php` 的 `enum` 列表，`ResponsiveJwtException` 才能解析业务码消息。
4. **配置发布（可选）**：`php think vendor:publish` 会把包的 `config/config.php` 发布为宿主的 `config/jwt.php`；不发布时使用内置默认配置。

## 配置

发布后的 `config/jwt.php` 与包内 `config/config.php` 内容一致（默认配置集中管理在 `config/`）：

```php
return [
    'token_mode'           => env('JWT_TOKEN_MODE', 'access_only'),
    'active_key_id'        => env('JWT_ACTIVE_KEY_ID', 'main'),
    'keys'                 => [
        'main' => [
            'algorithm' => 'HS256',
            'secret'    => env('JWT_SECRET', ''),
        ],
    ],
    'access_ttl'           => 60 * 60,
    'refresh_ttl'          => 7 * 24 * 60 * 60,
    'absolute_session_ttl' => 30 * 24 * 60 * 60,
    'leeway'               => 30,
    'atomic_claim_driver'  => env('JWT_ATOMIC_CLAIM_DRIVER', 'phpredis'),
    'issuer'               => env('JWT_ISSUER', 'think-jwt'),
    'audience'             => env('JWT_AUDIENCE', 'think-jwt-client'),
];
```

| 键 | 类型 | 默认值 | 说明 |
| --- | --- | --- | --- |
| `token_mode` | string | `access_only` | 仅 `access_only` / `access_refresh` |
| `active_key_id` | string | `main` | 必须存在于 `keys` |
| `keys` | array | `main` / HS256 | 密钥环；HS256 密钥至少 32 字节 |
| `access_ttl` | int | `3600` | Access Token 有效期（秒） |
| `refresh_ttl` | int | `604800` | Refresh Token 有效期（秒），仅双 Token 模式使用 |
| `absolute_session_ttl` | int | `2592000` | 会话绝对上限（秒） |
| `leeway` | int | `30` | 允许的时间偏移（秒） |
| `atomic_claim_driver` | string | `phpredis` | `phpredis` / `predis` / `memcached`，必须与缓存后端匹配 |
| `issuer` | string | `think-jwt` | 签发者 |
| `audience` | string | `think-jwt-client` | 受众 |

约束：

- `access_only` 要求 `absolute_session_ttl >= access_ttl`；`access_refresh` 还要求 `refresh_ttl > access_ttl`。
- `leeway` 上限为 `min(300, access_ttl)`，超出时抛出 `500102 ConfigInvalid`。
- RS256 的 `secret` 是至少 2048 位的 PEM 私钥，`public_key` 是对应公钥；EdDSA 需要 `ext-sodium`，密钥为单行 base64url 字符串，且配置阶段会校验公私钥是否配对。
- `atomic_claim_driver` 与缓存后端不匹配时直接抛 `500104 CacheError`，不降级。
- Token 采用无填充的规范化 base64url 编码，长度上限 16 KB；非规范编码或超长 Token 会被拒绝。

配置在 `JwtConfig` 首次被容器解析时一次性校验，无全局状态。用户配置与包内默认配置通过 `array_replace` 合并，因此只覆盖需要修改的键即可。

## 快速开始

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

IDE 友好的门面（只做委托，不持有状态）：

```php
use Initearth\ThinkJwt\adapter\think\facade\Jwt;

$issued = Jwt::issue('user-1', ['user_id' => 12]);
$verified = Jwt::verify($token);
$refreshed = Jwt::refresh($token);
$revoked = Jwt::revoke($token);
```

`issue()` 的 `data` 在 `access_only` 下包含 `access_token / session_id / subject / absolute_expires_at`，`access_refresh` 额外包含 `refresh_token`。`refresh()` 在 `access_only` 下返回 `401016 RefreshDisabled`。

`Result::$data` 是 `array<string, JsonValue>|null`；`$result->successful` / `$result->failed` 是属性钩子。`$result->context` 只用于日志或调试，不参与响应渲染，也不应序列化进响应。

挂载中间件后，校验成功会写入 `$request->auth`（业务数据）与 `$request->jwtClaims`（`Claims`）：

```php
// app/middleware.php
return [
    \Initearth\ThinkJwt\adapter\think\middleware\Authenticate::class,
];
```

## 扩展点

所有服务都通过容器契约绑定，可在应用的 `Service::register()` 中覆盖：

| 契约 | 默认实现 | 用途 |
| --- | --- | --- |
| `contract\Clock` | `infrastructure\SystemClock` | 时间源 |
| `contract\IdGenerator` | `infrastructure\RandomIdGenerator` | `jti` / `sid` 生成 |
| `contract\AtomicClaimDriver` | `infrastructure\atomicclaim\*` | 刷新重放原子标记 |
| `contract\AccessRevocationStore` / `SessionRevocationStore` / `RefreshReplayGuard` | `infrastructure\ThinkCacheTokenStore` | 注销与重放存储 |
| `contract\TokenExtractor` | `adapter\think\BearerTokenExtractor` | Bearer Token 提取 |

自定义失败响应可替换 `ResultRenderer`（其构造函数接收 `think-response` 的 `Formatter` 与 `Response`），或自行实现 `think-response` 的格式化契约。

## 弃用说明

| 弃用 API | 替代方式 | 状态 |
| --- | --- | --- |
| `KeyRing::active()` | `$keyRing->active`（属性钩子） | 自 2.0 弃用，后续主版本移除 |
| `AuthContext::subject()` | `$context->subject`（属性钩子） | 自 2.0 弃用，后续主版本移除 |

两者保留旧签名以维持向下兼容，调用时会触发 PHP 弃用提示。

## 业务码

业务码为六位整数，前三位即 HTTP 状态码：`200xxx` 成功、`401xxx` 认证失败、`500xxx` 服务端异常。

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

消息文案内置于 `JwtErrorCode::messages()`，并按 `think-enums` 的 case 名键约定写入 `enums` 语言包，应用可在语言包中覆盖。消息优先级：显式消息 → 已登记枚举的 `enums` 语言包/内置文案 → `response.messages` → `think-response` 状态码默认文案。

## 架构

```text
config/config.php         包默认配置，发布为宿主的 config/jwt.php
src/contract              Clock、IdGenerator、Result、TokenManager、存储契约
src/config                JwtConfig、KeyRing、SigningKey
src/enum                  Algorithm、TokenMode、TokenType、JwtErrorCode、AtomicClaimDriverType
src/domain                HeaderInspector、TokenDecoder、TokenManager、scheme/*（纯认证逻辑）
src/infrastructure        SystemClock、RandomIdGenerator、ThinkCacheTokenStore、atomicclaim/*
src/valueobject           Claims、TokenHeader、TokenPair、AuthContext
src/application           JwtService（异常 → Result，无状态）
src/adapter/think         Service、command、facade、BearerTokenExtractor、middleware
src/adapter/thinkresponse ResultRenderer、ResponsiveJwtException
```

## 常见问题

- **安装后接口仍然不需要认证？** 中间件必须手动挂载，包不会自动推入全局中间件。
- **刷新时报 `500104 CacheError`？** `atomic_claim_driver` 必须与实际缓存后端一致；Redis 驱动通过底层 handler 执行原子 `SET NX` / `ADD`。
- **Swoole 常驻内存下能用吗？** 可以，但不要把 `InMemoryTokenStore` 注册为单例，生产使用 `ThinkCacheTokenStore`。
- **Token 里能放敏感数据吗？** 不能。`data` 只是 base64url 编码，并非加密，客户端可读。
- **`jwt:secret` 会写文件吗？** 不会，只输出到标准输出，需自行写入 `.env`。

## 开发与 CI

```bash
composer test       # Pest
composer cs-check   # PHP-CS-Fixer（PSR-12）
composer analyse    # PHPStan Level 9
composer check      # 以上三项
```

CI 在 PHP 8.4 / 8.5 下以 stable 与 lowest 两组依赖运行上述检查，并强制 EdDSA 分支不被跳过。

## 许可证

[Apache-2.0](LICENSE)。变更记录见 [CHANGELOG.md](CHANGELOG.md)。
