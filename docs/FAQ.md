# FAQ

## 安装后接口仍然不需要认证？

本包不会自动挂载全局中间件。请在 `app/middleware.php` 中手动添加：

```php
return [
    \Initearth\ThinkJwt\adapter\think\middleware\Authenticate::class,
];
```

## 刷新时报 `500104 CacheError`？

`atomic_claim_driver` 必须与实际缓存后端一致：

| 配置值 | 后端 |
| --- | --- |
| `phpredis` | PHP Redis 扩展 |
| `predis` | Predis 客户端 |
| `memcached` | Memcached 扩展 |

驱动不匹配时不会降级，会直接抛出 `500104 CacheError`。另外，`access_only` 模式不支持刷新，会返回 `401016 RefreshDisabled`。

## Swoole 常驻内存下能用吗？

可以。服务本身无状态，可在常驻进程中复用。但生产环境不要使用 `InMemoryTokenStore`，应使用 `ThinkCacheTokenStore` 或你自己实现的注销/重放存储。

## Token 里能放敏感数据吗？

不能。JWT 的 `data` 只是 base64url 编码，并非加密，客户端可以解码读取。密码、身份证号、密钥等敏感信息不要写入 payload。

## `jwt:secret` 会写文件吗？

不会。它只把密钥打印到标准输出，需要你自行写入 `.env`：

```dotenv
[JWT]
JWT_SECRET = <生成的密钥>
```

## 如何覆盖错误码文案？

优先使用语言包，按 case 名索引：

```php
// lang/zh-cn/enums.php
return [
    \Initearth\ThinkJwt\enum\JwtErrorCode::class => [
        'TokenExpired' => '登录已过期，请重新登录',
    ],
];
```

也可以配置 `response.messages`，但语言包和枚举内置文案优先级更高。详见 [错误码](/错误码)。

## 为什么响应里看不到业务码文案？

请确认已把 `JwtErrorCode::class` 加入 `config/response.php` 的 `enum` 列表：

```php
return [
    'enum' => [\Initearth\ThinkJwt\enum\JwtErrorCode::class],
];
```

未注册时，`think-response` 无法把业务码映射到枚举 case。

## 如何做密钥轮换？

在 `keys` 中保留旧密钥，通过 `active_key_id` 指定当前签发密钥。验签时会根据 Token 头的 `kid` 选择对应密钥，旧 Token 可在有效期内继续通过校验。详见 [配置](/配置)。

## 为什么要显式校验 `alg` / `kid` / `typ`？

这是为了防止算法混淆与令牌类型混用。本包会拒绝 Header 中声明不在当前密钥环中的 `kid`、与密钥配置不一致的 `alg`，以及类型不匹配的 Token，并返回对应的 `401xxx` 业务码。

## 开发时如何运行检查？

```bash
composer test       # Pest
composer cs-check   # PHP-CS-Fixer
composer analyse    # PHPStan
composer check      # 以上三项
```
