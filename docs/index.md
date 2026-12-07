---
layout: home

hero:
  name: think-jwt
  text: ThinkPHP 8.1 的 JWT 认证扩展包
  tagline: 无状态验签、显式声明校验、密钥轮换与双 Token 原子刷新
  actions:
    - theme: brand
      text: 快速开始
      link: /安装
    - theme: alt
      text: 查看 API
      link: /API

features:
  - title: 无状态验签
    details: 自行完成 HS256 / RS256 / EdDSA 校验，不改写 firebase/php-jwt 的静态状态。
  - title: 两种令牌模式
    details: access_only 单 Token 注销；access_refresh 独立 Refresh Token 与原子轮换检测。
  - title: 强类型结果
    details: 核心只返回不可变 Result / AuthContext / Claims，HTTP 渲染交给 think-response。
  - title: 显式声明校验
    details: 严格校验 alg / kid / typ / mode / iss / aud，拒绝非规范 base64url 与超长 Token。
---

## 设计原则

- **认证与 HTTP 解耦**：`JwtService` 只返回强类型 `Result`，不感知请求、容器或全局状态。
- **安装不等于启用**：中间件、异常渲染与配置发布都需要你按需显式接入。
- **常驻内存安全**：服务无状态，可在 Think-Swoole 环境中复用；生产环境不要使用 `InMemoryTokenStore`。

> 包内已提供默认配置。最短可用路径是：安装依赖 → 生成密钥 → 配置 `JWT_SECRET` → 挂载中间件。

## 下一步

- [安装](/安装) — 环境要求、Composer 安装与启用清单
- [配置](/配置) — 全部配置项、约束与环境变量
- [API](/API) — `JwtService`、门面、`Result` 与渲染器
- [错误码](/错误码) — 六位业务码与文案覆盖
- [迁移](/迁移) — 依赖升级与命名空间迁移
