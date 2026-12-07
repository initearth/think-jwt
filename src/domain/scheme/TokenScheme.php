<?php

declare(strict_types=1);

namespace Initearth\ThinkJwt\domain\scheme;

use Initearth\ThinkJwt\enum\TokenMode;
use Initearth\ThinkJwt\valueobject\TokenPair;

interface TokenScheme
{
    public function mode(): TokenMode;

    public function supportsRefresh(): bool;

    /**
     * @param array<string, JsonValue> $data
     */
    public function issue(
        string $subject,
        array $data,
        ?string $sessionId = null,
        ?int $absoluteExpiresAt = null,
    ): TokenPair;
}
