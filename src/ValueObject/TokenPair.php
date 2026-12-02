<?php

declare(strict_types=1);

namespace Initearth\ThinkJwt\ValueObject;

final readonly class TokenPair
{
    public function __construct(
        public string $accessToken,
        public ?string $refreshToken,
        public string $sessionId,
        public string $subject,
        public int $absoluteExpiresAt,
    ) {
    }

    /**
     * @return array{access_token: string, refresh_token?: string, session_id: string, subject: string, absolute_expires_at: int}
     */
    public function toArray(): array
    {
        $data = [
            'access_token'       => $this->accessToken,
            'session_id'         => $this->sessionId,
            'subject'            => $this->subject,
            'absolute_expires_at' => $this->absoluteExpiresAt,
        ];
        if ($this->refreshToken !== null) {
            $data['refresh_token'] = $this->refreshToken;
        }

        return $data;
    }
}
