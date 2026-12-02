<?php

declare(strict_types=1);

namespace Initearth\ThinkJwt\Contracts;

use Initearth\ThinkJwt\ValueObject\Claims;
use Throwable;

final class Result
{
    public bool $successful {
        get => $this->code->isSuccess();
    }

    public bool $failed {
        get => !$this->successful;
    }

    /**
     * @param array<string, JsonValue>|null $data
     */
    public function __construct(
        public private(set) ResponseCode $code,
        public private(set) string $message = '',
        public private(set) ?array $data = null,
        public private(set) ?Throwable $error = null,
        public private(set) ?Throwable $context = null,
        public private(set) ?Claims $claims = null,
    ) {
    }

    /**
     * @param array<string, JsonValue>|null $data
     */
    public static function success(
        ResponseCode $code,
        ?array $data = null,
        string $message = '',
        ?Claims $claims = null,
    ): self {
        return new self($code, $message, $data, claims: $claims);
    }

    public static function failure(
        ResponseCode $code,
        string $message = '',
        ?Throwable $error = null,
        ?Throwable $context = null,
    ): self {
        return new self($code, $message, null, $error, $context);
    }
}
