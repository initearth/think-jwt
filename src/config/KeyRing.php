<?php

declare(strict_types=1);

namespace Initearth\ThinkJwt\config;

use Initearth\ThinkJwt\enum\JwtErrorCode;
use Initearth\ThinkJwt\exception\JwtException;

final class KeyRing
{
    /** @var array<string, SigningKey> */
    public private(set) array $keys;

    public private(set) string $activeId;

    public SigningKey $active {
        get => $this->keys[$this->activeId];
    }

    /**
     * @param array<string, SigningKey> $keys
     */
    public function __construct(string $activeId, array $keys)
    {
        if ($keys === [] || !isset($keys[$activeId])) {
            throw JwtException::of(JwtErrorCode::KeyInvalid);
        }

        $this->activeId = $activeId;
        $this->keys     = $keys;
    }

    public function find(string $id): ?SigningKey
    {
        return $this->keys[$id] ?? null;
    }

    /**
     * @deprecated 2.0 使用 $active 属性钩子；将在后续主版本移除。
     */
    #[\Deprecated(message: 'Use the $active property hook instead.', since: '2.0')]
    public function active(): SigningKey
    {
        return $this->active;
    }
}
