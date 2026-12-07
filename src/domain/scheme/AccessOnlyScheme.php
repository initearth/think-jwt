<?php

declare(strict_types=1);

namespace Initearth\ThinkJwt\domain\scheme;

use Initearth\ThinkJwt\enum\TokenMode;
use Initearth\ThinkJwt\valueobject\TokenPair;

/**
 * @internal
 */
final readonly class AccessOnlyScheme extends AbstractTokenScheme
{
    public function mode(): TokenMode
    {
        return TokenMode::AccessOnly;
    }

    public function supportsRefresh(): bool
    {
        return false;
    }

    /**
     * @param array<string, JsonValue> $data
     */
    public function issue(
        string $subject,
        array $data,
        ?string $sessionId = null,
        ?int $absoluteExpiresAt = null,
    ): TokenPair {
        $now = $this->clock->now();
        $sessionId ??= $this->ids->generate();
        $absoluteExpiresAt ??= $now + $this->config->absoluteSessionTtl;
        $this->assertIssueInput($subject, $absoluteExpiresAt, $now);

        $access = $this->accessClaims($subject, $data, $sessionId, $absoluteExpiresAt, $now);

        return new TokenPair(
            $this->decoder->encode($access),
            null,
            $sessionId,
            $subject,
            $absoluteExpiresAt,
        );
    }
}
