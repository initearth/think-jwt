<?php

declare(strict_types=1);

namespace Initearth\ThinkJwt\ValueObject;

final class AuthContext
{
    public string $subject {
        get => $this->claims->subject;
    }

    /**
     * @param array<string, JsonValue> $data
     */
    public function __construct(
        public private(set) Claims $claims,
        public private(set) array $data,
    ) {
    }

    #[\Deprecated(message: 'Use the $subject property hook instead.', since: '2.0')]
    public function subject(): string
    {
        return $this->subject;
    }
}
