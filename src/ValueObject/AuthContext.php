<?php

declare(strict_types=1);

namespace Initearth\ThinkJwt\ValueObject;

final readonly class AuthContext
{
    /**
     * @param array<string, mixed> $data
     */
    public function __construct(
        public Claims $claims,
        public array $data,
    ) {
    }

    public function subject(): string
    {
        return $this->claims->subject;
    }
}
