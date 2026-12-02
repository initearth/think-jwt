<?php

declare(strict_types=1);

namespace Initearth\ThinkJwt\Domain;

use Initearth\ThinkJwt\Config\JwtConfig;
use Initearth\ThinkJwt\Contracts\Clock;
use Initearth\ThinkJwt\Contracts\IdGenerator;
use Initearth\ThinkJwt\Contracts\TokenManager as TokenManagerContract;
use Initearth\ThinkJwt\Contracts\TokenStore;
use Initearth\ThinkJwt\Enums\JwtErrorCode;
use Initearth\ThinkJwt\Enums\TokenMode;
use Initearth\ThinkJwt\Enums\TokenType;
use Initearth\ThinkJwt\Exception\JwtException;
use Initearth\ThinkJwt\ValueObject\AuthContext;
use Initearth\ThinkJwt\ValueObject\Claims;
use Initearth\ThinkJwt\ValueObject\TokenPair;

final readonly class TokenManager implements TokenManagerContract
{
    public function __construct(
        private JwtConfig $config,
        private Clock $clock,
        private IdGenerator $ids,
        private TokenStore $store,
        private TokenDecoder $decoder,
    ) {
    }

    /**
     * @param array<string, mixed> $data
     */
    public function issue(string $subject, array $data = []): TokenPair
    {
        if ($this->config->mode === TokenMode::AccessOnly) {
            return $this->issueAccessOnly($subject, $data);
        }

        return $this->issuePair($subject, $data);
    }

    public function verify(string $token): AuthContext
    {
        $claims = $this->decoder->decode($token, TokenType::Access);

        if ($this->store->isSessionRevoked($claims->sessionId)) {
            throw JwtException::of(JwtErrorCode::SessionRevoked);
        }
        if ($this->store->isAccessRevoked($claims->jwtId)) {
            throw JwtException::of(JwtErrorCode::TokenLogout);
        }

        return new AuthContext($claims, $claims->data);
    }

    public function refresh(string $token): TokenPair
    {
        if ($this->config->mode !== TokenMode::AccessRefresh) {
            throw JwtException::of(JwtErrorCode::RefreshDisabled);
        }

        $claims = $this->decoder->decode($token, TokenType::Refresh);
        $now = $this->clock->now();

        if ($this->store->isSessionRevoked($claims->sessionId)) {
            throw JwtException::of(JwtErrorCode::SessionRevoked);
        }
        if ($claims->absoluteExpiresAt <= $now) {
            throw JwtException::of(JwtErrorCode::SessionRevoked);
        }

        $replacement = $this->issuePair(
            $claims->subject,
            $claims->data,
            $claims->sessionId,
            $claims->absoluteExpiresAt,
        );

        // Keep the replay marker for as long as JWT::$leeway can still accept this token.
        $replayTtl = max(
            0,
            min($claims->absoluteExpiresAt, $claims->expiration + $this->config->leeway) - $now,
        );
        if (!$this->store->tryRevokeRefresh($claims->jwtId, $replayTtl)) {
            throw JwtException::of(JwtErrorCode::RefreshTokenReused);
        }

        return $replacement;
    }

    public function revoke(string $token): void
    {
        $claims = $this->decodeForRevocation($token);
        $now = $this->clock->now();

        $this->store->revokeAccess($claims->jwtId, max(0, $claims->expiration - $now));
        $this->store->revokeSession($claims->sessionId, max(0, $claims->absoluteExpiresAt - $now));
    }

    /**
     * @param array<string, mixed> $data
     */
    private function issueAccessOnly(string $subject, array $data): TokenPair
    {
        $now = $this->clock->now();
        $sessionId = $this->ids->generate();
        $absoluteExpiresAt = $now + $this->config->absoluteSessionTtl;
        $this->assertIssueInput($subject, $absoluteExpiresAt, $now);

        $access = new Claims(
            $subject,
            TokenType::Access,
            TokenMode::AccessOnly,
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

        return new TokenPair(
            $this->decoder->encode($access),
            null,
            $sessionId,
            $subject,
            $absoluteExpiresAt,
        );
    }

    private function decodeForRevocation(string $token): Claims
    {
        try {
            return $this->decoder->decodeForRevocation($token, TokenType::Access);
        } catch (JwtException $e) {
            if ($e->errorCode !== JwtErrorCode::TokenTypeInvalid
                || $this->config->mode !== TokenMode::AccessRefresh) {
                throw $e;
            }

            return $this->decoder->decodeForRevocation($token, TokenType::Refresh);
        }
    }

    private function assertIssueInput(string $subject, int $absoluteExpiresAt, int $now): void
    {
        if ($subject === '' || $absoluteExpiresAt <= $now) {
            throw JwtException::of(JwtErrorCode::PayloadInvalid);
        }
    }

    /**
     * @param array<string, mixed> $data
     */
    private function issuePair(
        string $subject,
        array $data,
        ?string $sessionId = null,
        ?int $absoluteExpiresAt = null,
    ): TokenPair {
        $now = $this->clock->now();
        $sessionId ??= $this->ids->generate();
        $absoluteExpiresAt ??= $now + $this->config->absoluteSessionTtl;
        $this->assertIssueInput($subject, $absoluteExpiresAt, $now);

        $access = new Claims(
            $subject,
            TokenType::Access,
            TokenMode::AccessRefresh,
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
