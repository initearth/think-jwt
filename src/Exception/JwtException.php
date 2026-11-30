<?php

declare(strict_types=1);

namespace think\Exception;

use Initearth\ThinkResponse\Contracts\ResponsiveException;
use think\Enums\JwtErrorCode;
use Throwable;

final class JwtException extends \Exception implements ResponsiveException
{
    public function __construct(
        private readonly JwtErrorCode $errorCode,
        string $message = '',
        ?Throwable $previous = null
    ) {
        parent::__construct(
            $message !== '' ? $message : $errorCode->message(),
            $errorCode->value,
            $previous
        );
    }

    public function errorCode(): JwtErrorCode
    {
        return $this->errorCode;
    }

    public function responseCode(): int
    {
        return $this->errorCode->value;
    }

    public function responseMessage(): ?string
    {
        return $this->getMessage();
    }
}
