<?php

declare(strict_types=1);

namespace Initearth\ThinkJwt\Contracts;

use Initearth\ThinkJwt\ValueObject\AuthContext;
use Initearth\ThinkJwt\ValueObject\TokenPair;

interface TokenManager
{
    /**
     * @param array<string, JsonValue> $data
     */
    public function issue(string $subject, array $data = []): TokenPair;

    public function verify(string $token): AuthContext;

    public function refresh(string $token): TokenPair;

    public function revoke(string $token): void;
}
