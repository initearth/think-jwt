<?php

declare(strict_types=1);

namespace Initearth\ThinkJwt\ValueObject;

final readonly class TokenPair
{
    public function __construct(
        public string $accessToken,
        public string $refreshToken,
        public string $sessionId,
        public string $subject,
        public int $absoluteExpiresAt,
    ) {
    }

    /**
     * @return array{access_token: string, refresh_token: string, session_id: string, subject: string, absolute_expires_at: int}
     */
    public function toArray(): array
    {
        return [
            'access_token'       => $this->accessToken,
            'refresh_token'      => $this->refreshToken,
            'session_id'         => $this->sessionId,
            'subject'            => $this->subject,
            'absolute_expires_at' => $this->absoluteExpiresAt,
        ];
    }
}
