<?php

declare(strict_types=1);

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

    // 设为 true 时，access_refresh 模式下非原子缓存驱动上的刷新会失败而不是降级为不安全模式。
    'require_atomic_token_store' => env('JWT_REQUIRE_ATOMIC_TOKEN_STORE', '1'),

    'issuer'   => env('JWT_ISSUER', 'think-jwt'),
    'audience' => env('JWT_AUDIENCE', 'think-jwt-client'),
];
