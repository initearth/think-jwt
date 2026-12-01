<?php

declare(strict_types=1);

namespace Initearth\ThinkJwt\Contracts;

final readonly class Result
{
    public function __construct(
        public ResponseCode $code,
        public string $message,
        public mixed $data = null,
        public mixed $error = null,
    ) {
    }

    public static function success(ResponseCode $code, mixed $data = null, string $message = ''): self
    {
        return new self($code, $message !== '' ? $message : $code->message(), $data);
    }

    public static function failure(ResponseCode $code, string $message = '', mixed $error = null): self
    {
        return new self($code, $message !== '' ? $message : $code->message(), null, $error);
    }
}
