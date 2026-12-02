<?php

declare(strict_types=1);

namespace Initearth\ThinkJwt\Domain;

use Initearth\ThinkJwt\Config\JwtConfig;
use Initearth\ThinkJwt\Contracts\AccessRevocationStore;
use Initearth\ThinkJwt\Contracts\Clock;
use Initearth\ThinkJwt\Contracts\RefreshReplayGuard;
use Initearth\ThinkJwt\Contracts\SessionRevocationStore;
use Initearth\ThinkJwt\Contracts\TokenManager as TokenManagerContract;
use Initearth\ThinkJwt\Domain\Scheme\TokenScheme;
use Initearth\ThinkJwt\Enums\JwtErrorCode;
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
        private TokenScheme $scheme,
        private AccessRevocationStore $accessStore,
        private RefreshReplayGuard $refreshGuard,
        private SessionRevocationStore $sessionStore,
        private TokenDecoder $decoder,
    ) {
    }

    /**
     * @param array<string, mixed> $data
     */
    public function issue(string $subject, array $data = []): TokenPair
    {
        return $this->scheme->issue($subject, $data);
    }

    public function verify(string $token): AuthContext
    {
        $claims = $this->decoder->decode($token, TokenType::Access);

        if ($this->sessionStore->isSessionRevoked($claims->sessionId)) {
            throw JwtException::of(JwtErrorCode::SessionRevoked);
        }
        if ($this->accessStore->isAccessRevoked($claims->jwtId)) {
            throw JwtException::of(JwtErrorCode::TokenLogout);
        }

        return new AuthContext($claims, $claims->data);
    }

    public function refresh(string $token): TokenPair
    {
        if (!$this->scheme->supportsRefresh()) {
            throw JwtException::of(JwtErrorCode::RefreshDisabled);
        }

        $claims = $this->decoder->decode($token, TokenType::Refresh);
        $now = $this->clock->now();

        if ($this->sessionStore->isSessionRevoked($claims->sessionId)) {
            throw JwtException::of(JwtErrorCode::SessionRevoked);
        }
        if ($claims->absoluteExpiresAt <= $now) {
            throw JwtException::of(JwtErrorCode::SessionRevoked);
        }

        $replacement = $this->scheme->issue(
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
        if (!$this->refreshGuard->claimRefresh($claims->jwtId, $replayTtl)) {
            throw JwtException::of(JwtErrorCode::RefreshTokenReused);
        }

        return $replacement;
    }

    public function revoke(string $token): void
    {
        $claims = $this->decodeForRevocation($token);
        $now = $this->clock->now();

        $this->accessStore->revokeAccess($claims->jwtId, max(0, $claims->expiration - $now));
        $this->sessionStore->revokeSession($claims->sessionId, max(0, $claims->absoluteExpiresAt - $now));
    }

    private function decodeForRevocation(string $token): Claims
    {
        try {
            return $this->decoder->decodeForRevocation($token, TokenType::Access);
        } catch (JwtException $e) {
            if ($e->errorCode !== JwtErrorCode::TokenTypeInvalid || !$this->scheme->supportsRefresh()) {
                throw $e;
            }

            return $this->decoder->decodeForRevocation($token, TokenType::Refresh);
        }
    }
}
