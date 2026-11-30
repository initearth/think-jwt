# think-jwt

基于 [firebase/php-jwt](https://github.com/firebase/php-jwt) 的 **ThinkPHP 8** JWT 认证扩展，开箱即用，支持令牌签发、验证、刷新与注销（黑名单）。

## 特性

- 仅支持 **ThinkPHP 8**（不兼容 ThinkPHP 6）
- 基于 `firebase/php-jwt ^7.2`，默认 `HS256` 算法
- `Facade` 门面调用，一行代码即可签发 / 校验
- 令牌唯一标识（`jwt_ide`），配合缓存实现刷新与注销黑名单
- 返回结构采用 `initearth/think-response` 标准模式：`status / code / message / data / error`
- 完整错误码，便于前端统一处理

## 环境要求

| 依赖 | 版本 |
| --- | --- |
| PHP | `>= 8.4` |
| ThinkPHP | `^8.1` |
| firebase/php-jwt | `^7.2` |
| initearth/think-response | `^1.0` |
| initearth/think-enum | `^1.0` |

> 响应码、异常契约与消息解析均由 `initearth/think-response ^1.0` 提供。

## 安装

```sh
composer require initearth/think-jwt
```

安装后包配置会自动加载，不会覆盖应用已有的同名配置。请在 `.env` 中设置 `JWT_SECRET`；如需覆盖，可复制 `examples/config/jwt.php` 到应用 `config/jwt.php`。

## 配置

```php
<?php

declare(strict_types=1);

return [
    // 加密密钥，从 .env 读取，必须设置，否则构造时抛出异常
    'secret'  => env('JWT_SECRET', ''),
    // 刷新阈值（秒），用于判断令牌是否需要刷新，默认 10 小时
    'exp'     => (60 * 60) * 10,
    // 令牌有效期（秒），同时作为黑名单缓存时长，默认 7 天
    'refresh' => ((60 * 60) * 24) * 7,
];
```

> `JWT_SECRET` 为空时，`Jwt` 实例化即抛出 `未设置jwt秘钥`（错误码 `50002`）。请务必使用足够随机的密钥，不要使用示例中的默认字符串。

## 快速开始

```php
<?php

namespace app\controller;

use Initearth\ThinkResponse\Facade\Response;
use Initearth\ThinkResponse\Support\ResponseCode;
use think\facade\Jwt;
use think\Response as ThinkResponse;

class Auth
{
    /**
     * 签发令牌
     */
    public function create(): ThinkResponse
    {
        $token = Jwt::getToken(['user_id' => 12]);

        return Response::success(['token' => $token], '签发成功');
    }

    /**
     * 校验令牌
     */
    public function check(): ThinkResponse
    {
        $result = Jwt::Check(Jwt::getClientToken());

        return Response::json($result, ResponseCode::httpStatus($result['code']));
    }

    /**
     * 刷新令牌
     */
    public function refresh(): ThinkResponse
    {
        $result = Jwt::Refresh(Jwt::getClientToken());

        return Response::json($result, ResponseCode::httpStatus($result['code']));
    }

    /**
     * 注销令牌
     */
    public function logout(): ThinkResponse
    {
        $result = Jwt::Logout(Jwt::getClientToken());

        return Response::json($result, ResponseCode::httpStatus($result['code']));
    }
}
```

客户端传递方式仅支持请求头：

```http
Authorization: Bearer <token>
```

`Bearer` 大小写不敏感，但必须严格是 `Bearer <token>` 格式，其他格式返回空字符串。

## 中间件鉴权

将 [`examples/middleware/JwtAuth.php`](examples/middleware/JwtAuth.php) 复制到应用的 `app/middleware/JwtAuth.php`，然后按需要注册。

路由分组注册（`route/app.php`）：

```php
use think\facade\Route;

Route::group('api', function () {
    Route::get('profile', 'User/profile');
})->middleware(\app\middleware\JwtAuth::class);
```

全局注册（`app/middleware.php`）：

```php
return [
    \app\middleware\JwtAuth::class,
];
```

中间件行为：

- 仅从 `Authorization: Bearer <token>` 提取令牌；未提供时抛出 `JwtException`，由 `think-response` 统一转成 HTTP 401 与业务码 `401005`。
- 校验失败时透传标准五字段结构，`code` 为 6 位业务码，HTTP 状态码取其前三位。
- 校验通过后把载荷写入 `$request->user`，控制器可直接读取：

```php
// 控制器方法
public function profile(Request $request): ThinkResponse
{
    return Response::success($request->user);
}
```

### 跳过部分路由 / 应用 / 控制器

ThinkPHP 8 内核对全局中间件没有 `except` / `only` 配置，能否跳过取决于中间件挂在哪里。

**按路由跳过（推荐）**：不要注册到 `app/middleware.php`，只挂到需要鉴权的分组，公开接口放在分组外即可。路由上还可用 `->withoutMiddleware([JwtAuth::class])` 去掉单个动作，但它只能移除路由/分组上挂载的中间件，移除不了全局注册的那份。

```php
Route::post('auth/create', 'Auth/create'); // 公开接口

Route::group('api', function () {
    Route::get('profile', 'User/profile');
})->middleware(\app\middleware\JwtAuth::class);
```

**按控制器 / 操作跳过**：控制器声明 `$middleware`，用 `only` / `except` 按操作名过滤（小写匹配，多个用逗号）。这同样只作用于控制器自己声明的中间件：

```php
class UserController
{
    protected $middleware = [
        \app\middleware\JwtAuth::class => ['except' => 'login,register'],
        // 或 'only' => 'profile,update'
    ];
}
```

**全局注册时跳过**：只能在 `handle()` 开头加白名单提前放行。当前 `Request` 没有 `app()`，应用/分层用 `$request->layer(true)` 或路径前缀判断；控制器用 `$request->controller(true, true)`（第二个参数取末段），操作用 `$request->action(true)`：

```php
class JwtAuth
{
    private const array SKIP_LAYERS      = ['open', 'public'];
    private const array SKIP_CONTROLLERS = ['auth', 'health'];

    public function handle(Request $request, \Closure $next): ThinkResponse
    {
        if (in_array($request->layer(true), self::SKIP_LAYERS, true)
            || in_array($request->controller(true, true), self::SKIP_CONTROLLERS, true)) {
            return $next($request);
        }

        // 原有鉴权逻辑
    }
}
```

一句话建议：能不全局注册就不全局注册；确实要全局，就在中间件开头加白名单提前放行。

## API

| 方法 | 说明 | 返回 |
| --- | --- | --- |
| `getToken(array $data = [])` | 签发令牌，`$data` 为自定义载荷 | `string` JWT |
| `Check(string $token = '')` | 校验令牌有效性 | `array` `{status, code, message, data, error}` |
| `Refresh(string $token = '')` | 刷新令牌，旧令牌加入黑名单 | `array` `{status, code, message, data, error}` |
| `Logout(string $token = '')` | 注销令牌，加入黑名单 | `array` `{status, code, message, data, error}` |
| `Parse(string $token = '', int $type = 0)` | 解析令牌，`$type=0` 返回 `data`，`$type=1` 返回完整载荷 | `array` |
| `getRequestHeaders()` | 仅从 `$_SERVER['HTTP_AUTHORIZATION']` / `REDIRECT_HTTP_AUTHORIZATION` 严格提取 Bearer 令牌 | `string` |
| `getRequestToken(\think\Request $request)` | 从请求对象提取令牌，仅读 Authorization Bearer 头（含备用头） | `string` |
| `getClientToken()` | 从请求中提取令牌，仅读 Authorization Bearer 头，无需 Request 对象 | `string` |

### 返回结构

`Check`、`Refresh`、`Logout` 在库层面直接使用 `initearth/think-response` 的 `Formatter` 输出标准五字段结构：

```php
[
    'status'  => 'success', // success / error / fail
    'code'    => 200000,    // 统一业务码，前三位为 HTTP 状态码
    'message' => '操作成功',
    'data'    => [],        // 业务数据或新令牌
    'error'   => [],        // 错误详情
]
```

Jwt 统一业务码：

- 成功 → `200000` / `200100` / `200102` / `200103`
- 认证失败 → `401001` ~ `401009`
- 服务端异常 → `500100` ~ `500103`
- 客户端以 `status + code` 判断，不依赖消息文本

`Check()` / `Refresh()` / `Logout()` 已返回标准结构，用 `Response::json()` 原样输出，HTTP 状态码由业务码前三位推导：

```php
$result = Jwt::Check(Jwt::getClientToken());

return Response::json($result, ResponseCode::httpStatus($result['code']));
```

成功响应：

```json
{
  "status": "success",
  "code": 200000,
  "message": "操作成功",
  "data": {"user_id": 12},
  "error": {}
}
```

失败响应：

```json
{
  "status": "error",
  "code": 401008,
  "message": "令牌已注销",
  "data": {},
  "error": {}
}
```

### Parse 返回

```php
// $type = 0（默认）返回自定义业务数据
Jwt::Parse($token);

// $type = 1 返回完整载荷
// ['nbf' => ..., 'exp' => ..., 'jwt_ide' => ..., 'data' => [...]]
Jwt::Parse($token, 1);
```

## 错误码

所有错误码集中在 `think\Enums\JwtErrorCode`：

| 枚举 case | 业务码 | HTTP | 说明 |
| --- | --- | --- | --- |
| `Success` | `200000` | 200 | 业务成功码 |
| `TokenIssued` | `200100` | 200 | 令牌签发成功 |
| `TokenRefreshed` | `200102` | 200 | 令牌刷新成功 |
| `TokenLoggedOut` | `200103` | 200 | 令牌注销成功 |
| `InvalidToken` | `401001` | 401 | 令牌格式异常（对应 `UnexpectedValueException`） |
| `SignatureInvalid` | `401002` | 401 | 签名无效（对应 `SignatureInvalidException`） |
| `TokenNotYetValid` | `401003` | 401 | 令牌尚未生效（对应 `BeforeValidException`） |
| `PayloadInvalid` | `401004` | 401 | 载荷缺少 `jwt_ide` / `data` 等必要字段 |
| `TokenMissing` | `401005` | 401 | 未提供令牌 |
| `TokenNeedsRefresh` | `401006` | 401 | 令牌签发时长超过刷新阈值，需要刷新 |
| `TokenExpired` | `401007` | 401 | 令牌已过期（对应 `ExpiredException`） |
| `TokenLogout` | `401008` | 401 | 令牌已被注销（命中缓存黑名单） |
| `TokenDomain` | `401009` | 401 | 令牌算法或声明不被接受（对应 `DomainException`） |
| `EncryptError` | `500100` | 500 | 签发失败（对应 `JWT::encode()` 抛出的异常） |
| `SecretMissing` | `500101` | 500 | 未设置 JWT 密钥（对应 `InvalidArgumentException`） |
| `DomainConfigError` | `500102` | 500 | JWT 服务端配置异常 |
| `UnexpectedError` | `500103` | 500 | 认证处理异常 |

`Parse()` 抛出 `think\Exception\JwtException`：

- `$e->getCode()` 与 `$e->responseCode()` 都返回统一业务码（如 `401001`）
- `$e->errorCode()` 返回 `JwtErrorCode` 枚举实例
- `$e->responseMessage()` 返回安全的对外消息，不暴露 JWT 库原始异常

启用 `think-response` 异常处理器时可直接重新抛出，框架会统一转换：

```php
use think\Exception\JwtException;

try {
    Jwt::Parse($token);
} catch (JwtException $e) {
    throw $e;
}
```

也可以手动转换：

```php
use Initearth\ThinkResponse\Facade\Response;
use think\Enums\JwtErrorCode;
use think\Exception\JwtException;

try {
    Jwt::Parse($token);
} catch (JwtException $e) {
    return Response::fail('', $e->responseCode());
}
```

## 与 think-response 配置

在应用 `config/response.php` 中同时注册业务枚举与 JWT 枚举即可复用消息解析：

```php
'enum' => [
    \App\Enums\ResponseCode::class,
    \think\Enums\JwtErrorCode::class,
],
```

按顺序查找，首个命中的枚举生效；JWT 异常无需在 `response.exception.map` 中逐条配置。

## 黑名单机制

刷新与注销时，令牌的唯一标识 `jwt_ide` 会写入缓存（键名 `jwt_ide_{id}`，时长与 `refresh` 一致）。后续 `Parse` / `Check` 时命中缓存即判定令牌已注销。

> 请确保应用已配置缓存驱动，并保证多节点部署时缓存共享。

## 示例

完整示例见 [`examples/`](examples) 目录：

| 文件 | 说明 |
| --- | --- |
| `examples/config/jwt.php` | 配置文件模板，复制到应用 `config/jwt.php` 后按需覆盖 |
| `examples/controller/Auth.php` | 签发 / 校验 / 刷新 / 注销控制器 |
| `examples/middleware/JwtAuth.php` | 令牌鉴权中间件 |

路由注册（`route/app.php`）：

```php
use think\facade\Route;

Route::post('auth/create', 'Auth/create');
Route::get('auth/check', 'Auth/check');
Route::post('auth/refresh', 'Auth/refresh');
Route::post('auth/logout', 'Auth/logout');

// 需要鉴权的接口分组
Route::group('api', function () {
    // ...
})->middleware(\app\middleware\JwtAuth::class);
```

## 测试

```sh
composer install
composer test
```

## ThinkPHP-PanGu - 盘古ThinkPHP开源索引!
面向 ThinkPHP 的开源工程索引：组件、框架、服务与发布工具，按能力组织，持续整理。
仓库地址：**<https://github.com/initearth/ThinkPHP-PanGu/>**
在线站点：**<https://initearth.github.io/ThinkPHP-PanGu/>**
