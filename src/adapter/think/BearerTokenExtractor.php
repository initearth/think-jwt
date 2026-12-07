<?php

declare(strict_types=1);

namespace Initearth\ThinkJwt\adapter\think;

use Initearth\ThinkJwt\contract\TokenExtractor;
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

        if (!is_string($header)) {
            return '';
        }

        $header = trim($header);
        // 提取器只负责取出 Bearer 值；格式校验由 TokenDecoder 负责。
        // 这里限制长度并拒绝内嵌空白/控制字符，避免异常输入进入解码链。
        if (preg_match('/^Bearer[ \t]+(\S{1,16384})$/i', $header, $matches) !== 1) {
            return '';
        }

        return $matches[1];
    }
}
