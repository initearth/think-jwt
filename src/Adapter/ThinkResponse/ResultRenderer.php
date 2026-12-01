<?php

declare(strict_types=1);

namespace Initearth\ThinkJwt\Adapter\ThinkResponse;

use Initearth\ThinkJwt\Contracts\Result;
use think\Response as ThinkResponse;

final readonly class ResultRenderer
{
    /**
     * 生成与 think-response 一致的五字段结构，不依赖其可变内部实现。
     *
     * @return array<string, mixed>
     */
    public function toArray(Result $result): array
    {
        return [
            'status'  => $result->code->status(),
            'code'    => $result->code->code(),
            'message' => $result->message,
            'data'    => $this->normalizeData($result->data),
            'error'   => $this->normalizeError($result->error),
        ];
    }

    public function render(Result $result): ThinkResponse
    {
        return ThinkResponse::create($this->toArray($result), 'json', $result->code->httpStatus());
    }

    private function normalizeData(mixed $data): mixed
    {
        if ($data === null || $data === '' || $data === []) {
            return (object) [];
        }

        return $data;
    }

    private function normalizeError(mixed $error): mixed
    {
        if ($error === null || $error === '' || $error === []) {
            return (object) [];
        }

        if (is_string($error)) {
            return ['message' => $error];
        }

        return $error;
    }
}
