# 变更日志

本文件记录本项目所有值得关注的变更。

格式遵循 [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)，
项目版本遵循 [语义化版本](https://semver.org/spec/v2.0.0.html)。

## [未发布]

### 新增

- 新增 Apache-2.0 `LICENSE` 和本变更日志。
- 在 `config/config.php` 中内置默认配置；发布 `config/jwt.php` 为可选项。
- 新增 `cs-check` / `cs-fix` 脚本（基于 PHP-CS-Fixer），并使用覆盖 PHP 8.4/8.5、稳定依赖与最低依赖的单一 CI 矩阵。

### 新增

- 强制使用规范且无填充的 base64url，限制令牌长度上限为 16 KB，并在配置阶段校验 EdDSA 密钥对是否匹配。
- 为实现专用类添加 `@internal` 标记，并新增用于日志排查异常的 `Result::failureReason()`。

### 变更

- 将 `initearth/think-response` 升级至 `^9.0`，并将 `initearth/think-enum` 替换为 `initearth/think-enums` `^2.0`；现要求 `ext-mbstring`。
- `JwtErrorCode` 改用 v2 枚举契约；内置文案按 case 名索引，语言包也遵循相同约定。
- `ResultRenderer` 现通过 v9 `Response` 服务渲染，并按响应状态分派错误/失败码；其构造函数现要求传入 `Formatter` 和 `Response`。
- `leeway` 现限制为 `min(300, accessTtl)`。
- `SigningKey` 不再通过公开属性暴露密钥；`var_dump` 输出通过 `__debugInfo()` 做脱敏。
- 原子 claim 驱动在使用前会校验缓存后端是否提供所需原语。
- Bearer 提取会拒绝内嵌空白并限制令牌长度；`Claims` 会拒绝 `iat > exp`。
- 按照 ThinkPHP 包约定，源码目录与命名空间段现在统一使用小写。
- 默认配置统一收敛到根目录 `config/`，与官方包结构保持一致。
- `jwt:secret` 命令注册从 `boot()` 移至 `register()`。
- 保留已弃用的兼容方法（`KeyRing::active()`、`AuthContext::subject()`）并添加 `@deprecated` 标记，同时记录迁移路径。
- 测试重新分组为 `tests/core` 和 `tests/integration`。
- README 按简洁的官方风格重写。

## [1.0.0]

### 新增

- 无状态 JWT 验签，签名校验不依赖可变的静态状态。
- 支持 HS256、RS256 和 EdDSA 签名，并支持密钥环轮换。
- 支持 `access_only` 与 `access_refresh` 两种令牌模式；刷新轮换配合原子重放检测。
- ThinkPHP 8.1 服务提供者、中间件、门面和 `jwt:secret` 命令。
- 强类型 `Result` / `AuthContext`，与 HTTP 渲染解耦。
