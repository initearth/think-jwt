<?php

declare(strict_types=1);

namespace Initearth\ThinkJwt\Adapter\ThinkResponse;

use Initearth\ThinkResponse\Contracts\Formatter as FormatterContract;
use Initearth\ThinkResponse\Http\JsonResponse;
use Initearth\ThinkJwt\Contracts\Result;

final readonly class ResultRenderer
{
    public function __construct(private FormatterContract $formatter)
    {
    }

    /**
     * @return array<string, mixed>
     */
    public function toArray(Result $result): array
    {
        return $this->formatter->format(
            $result->data,
            $result->message,
            $result->code,
            $result->error,
            !$result->code->isSuccess(),
        );
    }

    public function render(Result $result): JsonResponse
    {
        return $result->code->isSuccess()
            ? $this->formatter->success($result->data, $result->message, $result->code)
            : $this->formatter->fail($result->message, $result->code, $result->error);
    }
}
