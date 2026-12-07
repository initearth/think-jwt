<?php

declare(strict_types=1);

namespace Initearth\ThinkJwt\domain;

use Initearth\ThinkJwt\config\JwtConfig;
use Initearth\ThinkJwt\contract\AccessRevocationStore;
use Initearth\ThinkJwt\contract\Clock;
use Initearth\ThinkJwt\contract\RefreshReplayGuard;
use Initearth\ThinkJwt\contract\SessionRevocationStore;
use Initearth\ThinkJwt\contract\TokenManager as TokenManagerContract;
use Initearth\ThinkJwt\domain\scheme\TokenScheme;
use Initearth\ThinkJwt\enum\JwtErrorCode;
use Initearth\ThinkJwt\enum\TokenType;
use Initearth\ThinkJwt\exception\JwtException;
use Initearth\ThinkJwt\valueobject\AuthContext;
use Initearth\ThinkJwt\valueobject\Claims;
use Initearth\ThinkJwt\valueobject\TokenPair;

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
     * @param array<string, JsonValue> $data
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
        if (!$this->config->refreshEnabled) {
            throw JwtException::of(JwtErrorCode::RefreshDisabled);
        }

        $claims = $this->decoder->decode($token, TokenType::Refresh);
        $now    = $this->clock->now();

        if ($this->sessionStore->isSessionRevoked($claims->sessionId)
            || $claims->absoluteExpiresAt <= $now) {
            throw JwtException::of(JwtErrorCode::SessionRevoked);
        }

        $replacement = $this->scheme->issue(
            $claims->subject,
            $claims->data,
            $claims->sessionId,
            $claims->absoluteExpiresAt,
        );

        // 保留重放标记直到 leeway 不再接受该 token。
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
        $now    = $this->clock->now();

        $this->accessStore->revokeAccess($claims->jwtId, max(0, $claims->expiration - $now));
        $this->sessionStore->revokeSession($claims->sessionId, max(0, $claims->absoluteExpiresAt - $now));
    }

    private function decodeForRevocation(string $token): Claims
    {
        try {
            return $this->decoder->decodeForRevocation($token, TokenType::Access);
        } catch (JwtException $e) {
            if ($e->errorCode !== JwtErrorCode::TokenTypeInvalid || !$this->config->refreshEnabled) {
                throw $e;
            }

            return $this->decoder->decodeForRevocation($token, TokenType::Refresh);
        }
    }
}
