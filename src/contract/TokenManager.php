<?php

declare(strict_types=1);

namespace Initearth\ThinkJwt\contract;

use Initearth\ThinkJwt\valueobject\AuthContext;
use Initearth\ThinkJwt\valueobject\TokenPair;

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
