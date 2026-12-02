<?php

declare(strict_types=1);

namespace Initearth\ThinkJwt\Contracts;

use Initearth\ThinkJwt\ValueObject\Claims;
use Throwable;

final readonly class Result
{
    public function __construct(
        public ResponseCode $code,
        public string $message = '',
        public mixed $data = null,
        public mixed $error = null,
        public ?Throwable $context = null,
        public ?Claims $claims = null,
    ) {
    }

    public static function success(
        ResponseCode $code,
        mixed $data = null,
        string $message = '',
        ?Claims $claims = null,
    ): self {
        return new self($code, $message, $data, claims: $claims);
    }

    public static function failure(
        ResponseCode $code,
        string $message = '',
        mixed $error = null,
        ?Throwable $context = null,
    ): self {
        return new self($code, $message, null, $error, $context);
    }
}
