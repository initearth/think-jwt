# Changelog

All notable changes to this project are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and the project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Apache-2.0 `LICENSE` and this changelog.
- Bundled default configuration in `config/config.php`; publishing `config/jwt.php` is optional.
- `cs-check` / `cs-fix` scripts with PHP-CS-Fixer and a single CI matrix covering PHP 8.4/8.5 with stable and lowest dependencies.

### Added

- Canonical, unpadded base64url enforcement, a 16 KB token length limit, and configuration-time EdDSA key-pair matching.
- `@internal` markers on implementation-only classes and `Result::failureReason()` for log-oriented exception access.

### Changed

- `leeway` is now capped at `min(300, accessTtl)`.
- `SigningKey` no longer exposes its secret via a public property; `var_dump` output is redacted via `__debugInfo()`.
- Atomic claim drivers verify that the cache backend exposes the required primitive before use.
- Bearer extraction rejects embedded whitespace and caps token length; `Claims` rejects `iat > exp`.
- Source directories and namespace segments are now lowercase throughout, per the ThinkPHP package convention.
- Default configuration centralized in the root `config/` directory, matching the official package layout.
- `jwt:secret` command registration moved from `boot()` to `register()`.
- Deprecated compatibility methods (`KeyRing::active()`, `AuthContext::subject()`) retained with `@deprecated` markers and documented migration paths.
- Tests regrouped into `tests/core` and `tests/integration`.
- README rewritten to the concise official style.

## [1.0.0]

### Added

- Stateless JWT verification with signature validation performed without mutable static state.
- HS256, RS256 and EdDSA signing with key-ring rotation.
- `access_only` and `access_refresh` token modes; refresh rotation with atomic replay detection.
- ThinkPHP 8.1 service provider, middleware, facade and `jwt:secret` command.
- Strongly typed `Result` / `AuthContext` decoupled from HTTP rendering.
