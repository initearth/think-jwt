<?php

declare(strict_types=1);

namespace Initearth\ThinkJwt\Exception;

use Initearth\ThinkJwt\Enums\JwtErrorCode;
use RuntimeException;
use Throwable;

final class JwtException extends RuntimeException
{
    public function __construct(
        public readonly JwtErrorCode $errorCode,
        string $message = '',
        ?Throwable $previous = null,
    ) {
        parent::__construct(
            $message !== '' ? $message : $errorCode->message(),
            $errorCode->code(),
            $previous,
        );
    }

    public static function of(JwtErrorCode $code, ?Throwable $previous = null, string $message = ''): self
    {
        return new self($code, $message, $previous);
    }
}
