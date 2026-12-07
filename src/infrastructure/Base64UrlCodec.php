<?php

declare(strict_types=1);

namespace Initearth\ThinkJwt\infrastructure;

/**
 * @internal
 *
 * RFC 7515 要求的无填充、规范化 base64url 编解码。
 */
final class Base64UrlCodec
{
    public static function decode(string $value): string
    {
        if ($value === '' || preg_match('/^[A-Za-z0-9_-]+$/', $value) !== 1) {
            return '';
        }

        $decoded = base64_decode(strtr($value, '-_', '+/'), true);
        if ($decoded === false) {
            return '';
        }

        $canonical = rtrim(strtr(base64_encode($decoded), '+/', '-_'), '=');

        return hash_equals($canonical, $value) ? $decoded : '';
    }
}
