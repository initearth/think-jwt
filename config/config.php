<?php

declare(strict_types=1);

return [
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
    'access_ttl' => 15 * 60,

    // Refresh Token 有效期（秒）。
    'refresh_ttl' => 7 * 24 * 60 * 60,

    // 会话绝对上限（秒），防止无限续期。
    'absolute_session_ttl' => 30 * 24 * 60 * 60,

    // 允许的时间偏移（秒），用于抵消服务器时钟误差。
    'leeway' => 30,

    'issuer'   => env('JWT_ISSUER', 'think-jwt'),
    'audience' => env('JWT_AUDIENCE', 'think-jwt-client'),
];
