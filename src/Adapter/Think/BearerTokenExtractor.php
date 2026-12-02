<?php

declare(strict_types=1);

namespace Initearth\ThinkJwt\Adapter\Think;

use Initearth\ThinkJwt\Contracts\TokenExtractor;
use think\Request;

/**
 * 无状态提取器：每次调用只读取传入的当前 Request，不持有请求上下文。
 */
final readonly class BearerTokenExtractor implements TokenExtractor
{
    public function extract(Request $request): string
    {
        $header = $request->header('authorization');
        if (!is_string($header) || trim($header) === '') {
            $header = $request->server('HTTP_AUTHORIZATION')
                ?: $request->server('REDIRECT_HTTP_AUTHORIZATION');
        }

        if (!is_string($header) || preg_match('/^Bearer\s+(.+)$/i', trim($header), $matches) !== 1) {
            return '';
        }

        return trim($matches[1]);
    }
}
