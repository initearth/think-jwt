<?php

declare(strict_types=1);

return [
    'active_key_id' => env('JWT_ACTIVE_KEY_ID', 'main'),

    'keys' => [
        'main' => [
            'algorithm' => 'HS256',
            'secret'    => env('JWT_SECRET', ''),
        ],
    ],

    'access_ttl'           => 15 * 60,
    'refresh_ttl'          => 7 * 24 * 60 * 60,
    'absolute_session_ttl' => 30 * 24 * 60 * 60,
    'leeway'               => 30,
    'require_atomic_token_store' => env('JWT_REQUIRE_ATOMIC_TOKEN_STORE', '0'),

    'issuer'   => env('JWT_ISSUER', 'think-jwt'),
    'audience' => env('JWT_AUDIENCE', 'think-jwt-client'),
];
