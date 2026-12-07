<?php

declare(strict_types=1);

namespace Initearth\ThinkJwt\adapter\thinkresponse;

use Initearth\ThinkJwt\contract\Result;
use Initearth\ThinkResponse\Contracts\ArrayFormatter as ArrayFormatterContract;
use Initearth\ThinkResponse\Contracts\Formatter as FormatterContract;
use Initearth\ThinkResponse\Http\JsonResponse;
use LogicException;

/**
 * @internal
 */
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
     * @return array<string, JsonValue>
     */
    public function toArray(Result $result): array
    {
        /** @var array<string, JsonValue> $formatted */
        $formatted = $this->arrayFormatter->format(
            $result->data,
            $result->message,
            $result->code,
            $result->error,
        );

        return $formatted;
    }

    public function render(Result $result): JsonResponse
    {
        return $result->code->isSuccess()
            ? $this->formatter->success($result->data, $result->message, $result->code)
            : $this->formatter->fail($result->message, $result->code, $result->error);
    }
}
