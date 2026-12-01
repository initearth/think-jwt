<?php

declare(strict_types=1);

namespace Initearth\ThinkJwt\Config;

use Initearth\ThinkJwt\Enums\Algorithm;
use Initearth\ThinkJwt\Enums\JwtErrorCode;
use Initearth\ThinkJwt\Exception\JwtException;

final readonly class KeyRing
{
    /** @var array<string, SigningKey> */
    private array $keys;

    /**
     * @param array<string, SigningKey> $keys
     */
    public function __construct(
        public string $activeId,
        array $keys,
    ) {
        if ($keys === [] || !isset($keys[$activeId])) {
            throw JwtException::of(JwtErrorCode::KeyInvalid);
        }

        $this->keys = $keys;
    }

    public function active(): SigningKey
    {
        return $this->keys[$this->activeId];
    }

    public function find(string $id): ?SigningKey
    {
        return $this->keys[$id] ?? null;
    }

    /**
     * @return array<string, Algorithm>
     */
    public function algorithms(): array
    {
        return array_map(static fn (SigningKey $key): Algorithm => $key->algorithm, $this->keys);
    }
}
