<?php

declare(strict_types=1);

namespace Initearth\ThinkJwt\contract;

use Initearth\ThinkJwt\valueobject\Claims;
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
        /** 面向响应渲染的错误；不应包含内部异常细节。 */
        public private(set) ?Throwable $error = null,
        /** 仅用于日志/调试的内部异常，绝不参与响应渲染。 */
        public private(set) ?Throwable $context = null,
        public private(set) ?Claims $claims = null,
    ) {
    }

    /**
     * 用于日志的内部异常：优先取原始异常，其次取业务异常。
     */
    public function failureReason(): ?Throwable
    {
        return $this->context ?? $this->error;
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
