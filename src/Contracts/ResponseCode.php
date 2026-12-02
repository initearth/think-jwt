<?php

declare(strict_types=1);

namespace Initearth\ThinkJwt\Contracts;

use Initearth\ThinkEnum\Support\Contracts\DescribableEnum;
use Initearth\ThinkResponse\Enums\ResponseStatus;

interface ResponseCode extends DescribableEnum, \BackedEnum
{
    public function code(): int;

    public function httpStatus(): int;

    public function status(): ResponseStatus;

    public function isSuccess(): bool;
}
