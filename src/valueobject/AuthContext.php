<?php

declare(strict_types=1);

namespace Initearth\ThinkJwt\valueobject;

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

    /**
     * @deprecated 2.0 使用 $subject 属性钩子；将在后续主版本移除。
     */
    #[\Deprecated(message: 'Use the $subject property hook instead.', since: '2.0')]
    public function subject(): string
    {
        return $this->subject;
    }
}
