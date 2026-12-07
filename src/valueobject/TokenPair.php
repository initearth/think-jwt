<?php

declare(strict_types=1);

namespace Initearth\ThinkJwt\valueobject;

final class TokenPair
{
    public bool $hasRefresh {
        get => $this->refreshToken !== null;
    }

    public function __construct(
        public private(set) string $accessToken,
        public private(set) ?string $refreshToken,
        public private(set) string $sessionId,
        public private(set) string $subject,
        public private(set) int $absoluteExpiresAt,
    ) {
    }

    /**
     * @return array{access_token: string, session_id: string, subject: string, absolute_expires_at: int, refresh_token?: string}
     */
    public function toArray(): array
    {
        $data = [
            'access_token'        => $this->accessToken,
            'session_id'          => $this->sessionId,
            'subject'             => $this->subject,
            'absolute_expires_at' => $this->absoluteExpiresAt,
        ];
        if ($this->refreshToken !== null) {
            $data['refresh_token'] = $this->refreshToken;
        }

        return $data;
    }
}
