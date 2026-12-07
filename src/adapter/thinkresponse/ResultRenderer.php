<?php

declare(strict_types=1);

namespace Initearth\ThinkJwt\adapter\thinkresponse;

use Initearth\ThinkJwt\contract\Result;
use Initearth\ThinkResponse\contract\Formatter as FormatterContract;
use Initearth\ThinkResponse\enums\ResponseStatus;
use Initearth\ThinkResponse\http\JsonResponse;
use Initearth\ThinkResponse\Response;
use Initearth\ThinkResponse\value\Code;

/**
 * @internal
 */
final readonly class ResultRenderer
{
    public function __construct(
        private FormatterContract $formatter,
        private Response $response,
    ) {
    }

    /**
     * @return array<string, JsonValue>
     */
    public function toArray(Result $result): array
    {
        /** @var array<string, JsonValue> $formatted */
        $formatted = $this->formatter->format(
            Code::parse($result->code),
            $result->message,
            $result->data,
            $result->error,
        );

        return $formatted;
    }

    public function render(Result $result): JsonResponse
    {
        return match ($result->code->status()) {
            ResponseStatus::SUCCESS => $this->response->success(
                $result->data,
                $result->message,
                $result->code,
            ),
            ResponseStatus::ERROR => $this->response->error(
                $result->error,
                $result->message,
                $result->code,
            ),
            ResponseStatus::FAIL => $this->response->fail(
                $result->error,
                $result->message,
                $result->code,
            ),
        };
    }
}
