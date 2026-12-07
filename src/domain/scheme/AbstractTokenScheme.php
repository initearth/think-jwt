<?php

declare(strict_types=1);

namespace Initearth\ThinkJwt\domain\scheme;

use Initearth\ThinkJwt\config\JwtConfig;
use Initearth\ThinkJwt\contract\Clock;
use Initearth\ThinkJwt\contract\IdGenerator;
use Initearth\ThinkJwt\domain\TokenDecoder;
use Initearth\ThinkJwt\enum\JwtErrorCode;
use Initearth\ThinkJwt\enum\TokenMode;
use Initearth\ThinkJwt\enum\TokenType;
use Initearth\ThinkJwt\exception\JwtException;
use Initearth\ThinkJwt\valueobject\Claims;

/**
 * @internal
 */
abstract readonly class AbstractTokenScheme implements TokenScheme
{
    public function __construct(
        protected JwtConfig $config,
        protected Clock $clock,
        protected IdGenerator $ids,
        protected TokenDecoder $decoder,
    ) {
    }

    abstract public function mode(): TokenMode;

    public function supportsRefresh(): bool
    {
        return $this->mode()->supportsRefresh();
    }

    /**
     * @param array<string, JsonValue> $data
     */
    protected function accessClaims(
        string $subject,
        array $data,
        string $sessionId,
        int $absoluteExpiresAt,
        int $now,
    ): Claims {
        return new Claims(
            $subject,
            TokenType::Access,
            $this->mode(),
            $this->ids->generate(),
            $sessionId,
            $now,
            $now,
            min($now + $this->config->accessTtl, $absoluteExpiresAt),
            $absoluteExpiresAt,
            $this->config->issuer,
            $this->config->audience,
            $data,
        );
    }

    protected function assertIssueInput(string $subject, int $absoluteExpiresAt, int $now): void
    {
        if ($subject === '' || $absoluteExpiresAt <= $now) {
            throw JwtException::of(JwtErrorCode::PayloadInvalid);
        }
    }
}
