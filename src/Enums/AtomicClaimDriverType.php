<?php

declare(strict_types=1);

namespace Initearth\ThinkJwt\Enums;

enum AtomicClaimDriverType: string
{
    case PhpRedis = 'phpredis';
    case Predis = 'predis';
    case Memcached = 'memcached';
}
