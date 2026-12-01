<?php

declare(strict_types=1);

namespace Initearth\ThinkJwt\Contracts;

interface ResponseCode
{
    public function code(): int;

    public function httpStatus(): int;

    public function status(): string;

    public function isSuccess(): bool;

    public function message(): string;
}
