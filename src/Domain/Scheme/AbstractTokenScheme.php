<?php

declare(strict_types=1);

namespace Initearth\ThinkJwt\Domain\Scheme;

use Initearth\ThinkJwt\Config\JwtConfig;
use Initearth\ThinkJwt\Contracts\Clock;
use Initearth\ThinkJwt\Contracts\IdGenerator;
use Initearth\ThinkJwt\Domain\TokenDecoder;
use Initearth\ThinkJwt\Enums\JwtErrorCode;
use Initearth\ThinkJwt\Enums\TokenMode;
use Initearth\ThinkJwt\Enums\TokenType;
use Initearth\ThinkJwt\Exception\JwtException;
use Initearth\ThinkJwt\ValueObject\Claims;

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
        return $this->mode() === TokenMode::AccessRefresh;
    }

    /**
     * @param array<string, mixed> $data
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
