<?php

declare(strict_types=1);

namespace Initearth\ThinkJwt\Adapter\ThinkResponse;

use Initearth\ThinkResponse\Contracts\ResponsiveException;
use Initearth\ThinkJwt\Contracts\ResponseCode;
use RuntimeException;

final class ResponsiveJwtException extends RuntimeException implements ResponsiveException
{
    public function __construct(
        private readonly ResponseCode $errorCode,
        string $message = '',
    ) {
        parent::__construct($message !== '' ? $message : $errorCode->message(), $errorCode->code());
    }

    public static function fromCode(ResponseCode $code, string $message = ''): self
    {
        return new self($code, $message);
    }

    public function responseCode(): int
    {
        return $this->errorCode->code();
    }

    public function responseMessage(): string
    {
        return $this->getMessage();
    }
}
