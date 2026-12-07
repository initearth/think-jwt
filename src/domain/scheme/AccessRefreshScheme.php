<?php

declare(strict_types=1);

namespace Initearth\ThinkJwt\domain\scheme;

use Initearth\ThinkJwt\enum\TokenMode;
use Initearth\ThinkJwt\enum\TokenType;
use Initearth\ThinkJwt\valueobject\Claims;
use Initearth\ThinkJwt\valueobject\TokenPair;

/**
 * @internal
 */
final readonly class AccessRefreshScheme extends AbstractTokenScheme
{
    public function mode(): TokenMode
    {
        return TokenMode::AccessRefresh;
    }

    public function supportsRefresh(): bool
    {
        return true;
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
        $refresh = new Claims(
            $subject,
            TokenType::Refresh,
            TokenMode::AccessRefresh,
            $this->ids->generate(),
            $sessionId,
            $now,
            $now,
            min($now + $this->config->refreshTtl, $absoluteExpiresAt),
            $absoluteExpiresAt,
            $this->config->issuer,
            $this->config->audience,
            $data,
        );

        return new TokenPair(
            $this->decoder->encode($access),
            $this->decoder->encode($refresh),
            $sessionId,
            $subject,
            $absoluteExpiresAt,
        );
    }
}
