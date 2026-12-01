# think-jwt

面向 **PHP 8.4 + ThinkPHP 8.1** 的 JWT 认证包。全新架构，不保留旧版 API 与配置别名。

核心设计：

- 核心层不依赖 `think-response`，只返回强类型 `Result` / `AuthContext`。
- 认证模型采用 **短 Access Token + 独立 Refresh Token + 轮换检测**。
- 密钥环支持多密钥与平滑轮换，显式校验 `alg` / `kid`，不依赖异常消息文本。
- Claims 使用 `jti / sid / sub / iat / nbf / exp / abs / iss / aud` 标准声明。
- 响应结构由 `think-response` 适配层统一渲染为 `status / code / message / data / error`。

## 环境要求

| 依赖 | 版本 |
| --- | --- |
| PHP | `>=8.4` |
| topthink/framework | `^8.1` |
| firebase/php-jwt | `^7.2` |
| initearth/think-response | `^1.3` |

## 安装

```bash
composer require initearth/think-jwt
```

包服务由 `extra.think.services` 自动注册。配置发布：

```bash
php think vendor:publish
```

请在 `.env` 中设置 `JWT_SECRET`，至少 32 字节。

## 配置

```php
return [
    'active_key_id' => env('JWT_ACTIVE_KEY_ID', 'main'),

    'keys' => [
        'main' => [
            'algorithm' => 'HS256',
            'secret'    => env('JWT_SECRET', ''),
        ],
        // 轮换时添加新密钥，并把 active_key_id 指向它
        // 'next' => ['algorithm' => 'RS256', 'secret' => env('JWT_NEXT_PUBLIC_KEY', '')],
    ],

    'access_ttl'           => 15 * 60,
    'refresh_ttl'          => 7 * 24 * 60 * 60,
    'absolute_session_ttl' => 30 * 24 * 60 * 60,
    'leeway'               => 30,

    'issuer'   => env('JWT_ISSUER', 'think-jwt'),
    'audience' => env('JWT_AUDIENCE', 'think-jwt-client'),
];
```

约束：

- `refresh_ttl > access_ttl`
- `absolute_session_ttl >= refresh_ttl`
- HS256 密钥至少 32 字节
- `active_key_id` 必须存在于 `keys`

## 使用

所有应用方法返回 `Initearth\ThinkJwt\Contracts\Result`，不再返回数组、不再抛出给控制器处理。

```php
use Initearth\ThinkJwt\Adapter\Think\Facade\Jwt;
use Initearth\ThinkJwt\Adapter\ThinkResponse\ResultRenderer;

$issued = Jwt::issue('user-1', ['user_id' => 12]);
// $issued->data: access_token / refresh_token / session_id / subject / absolute_expires_at

$verified = Jwt::verify();          // 未传 token 时从 Authorization: Bearer 提取
$refreshed = Jwt::refresh();        // 旧 refresh token 立即轮换失效
$revoked = Jwt::revoke();           // 撤销 access token 与整个会话

$response = app(ResultRenderer::class)->render($verified);
```

`ResultRenderer::toArray()` 可直接用于断言或自定义输出：

```php
$payload = app(ResultRenderer::class)->toArray($verified);
// [
//   'status' => 'success',
//   'code' => 200000,
//   'message' => '操作成功',
//   'data' => [...],
//   'error' => {},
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

业务码为六位整数，前三位即 HTTP 状态码。

| 范围 | 含义 | `status` |
| --- | --- | --- |
| `200xxx` | 成功 | `success` |
| `401xxx` | 认证失败 | `error` |
| `500xxx` | 服务端异常 | `fail` |

主要错误码：

| code | 说明 |
| --- | --- |
| `200000` / `200102` / `200103` | 签发成功 / 刷新成功 / 注销成功 |
| `401001` | 令牌格式异常 |
| `401002` | 签名无效 |
| `401003` | 令牌尚未生效 |
| `401004` | 载荷无效 |
| `401005` | 未提供令牌 |
| `401006` | 令牌已过期 |
| `401007` | 令牌已注销 |
| `401009` | 算法不被接受 |
| `401010` | 密钥标识无效 |
| `401011` | 令牌类型不匹配 |
| `401012` | 会话已失效 |
| `401013` | 刷新令牌被复用 |
| `401014` / `401015` | issuer / audience 不匹配 |
| `500100` ~ `500104` | 签发、密钥、配置、存储、未知异常 |

## 架构

```text
src/Contracts        Clock、IdGenerator、Result、ResponseCode、TokenManager、TokenStore
src/Config           JwtConfig、KeyRing、SigningKey（只读配置对象）
src/Enums            Algorithm、TokenType、JwtErrorCode
src/Domain           HeaderInspector、TokenDecoder、TokenManager（纯认证逻辑）
src/Infrastructure   SystemClock、RandomIdGenerator、InMemoryTokenStore、ThinkCacheTokenStore
src/Application      JwtService（异常 → Result）
src/Adapter/Think    Service、Facade、BearerTokenExtractor、Authenticate 中间件
src/Adapter/ThinkResponse  ResultRenderer、ResponsiveJwtException
```

## 测试

```bash
composer test
composer analyse
```

测试覆盖：配置校验、签发/验签、类型隔离、刷新轮换与复用检测、注销、篡改签名、`alg`/`kid` 攻击、过期、issuer/audience、缓存 TTL、Result 渲染契约、Bearer 提取与中间件。

## 示例

- `examples/config/jwt.php`
- `examples/controller/Auth.php`
- `examples/middleware/JwtAuth.php`
