<?php

declare(strict_types=1);

namespace Initearth\ThinkJwt\Adapter\ThinkResponse;

use Initearth\ThinkJwt\Contracts\Result;
use Initearth\ThinkResponse\Contracts\ArrayFormatter as ArrayFormatterContract;
use Initearth\ThinkResponse\Contracts\Formatter as FormatterContract;
use Initearth\ThinkResponse\Http\JsonResponse;
use LogicException;

final readonly class ResultRenderer
{
    private ArrayFormatterContract $arrayFormatter;

    public function __construct(
        private FormatterContract $formatter,
        ?ArrayFormatterContract $arrayFormatter = null,
    ) {
        if ($arrayFormatter === null && !$formatter instanceof ArrayFormatterContract) {
            throw new LogicException('ResultRenderer requires an array-capable response formatter.');
        }

        $this->arrayFormatter = $arrayFormatter ?? $formatter;
    }

    /**
     * @return array<string, mixed>
     */
    public function toArray(Result $result): array
    {
        return $this->arrayFormatter->format(
            $result->data,
            $result->message,
            $result->code,
            $result->error,
        );
    }

    public function render(Result $result): JsonResponse
    {
        return $result->code->isSuccess()
            ? $this->formatter->success($result->data, $result->message, $result->code)
            : $this->formatter->fail($result->message, $result->code, $result->error);
    }
}
