<?php

declare(strict_types=1);

namespace Initearth\ThinkJwt\Domain\Scheme;

use Initearth\ThinkJwt\Enums\TokenMode;
use Initearth\ThinkJwt\ValueObject\TokenPair;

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
