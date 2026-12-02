<?php

declare(strict_types=1);

namespace Initearth\ThinkJwt\Adapter\Think;

use Initearth\ThinkJwt\Contracts\TokenExtractor;
use think\Request;

final readonly class BearerTokenExtractor implements TokenExtractor
{
    public function __construct(private Request $request)
    {
    }

    public function extract(): string
    {
        $header = $this->request->header('authorization');
        if (!is_string($header) || trim($header) === '') {
            $header = $this->request->server('HTTP_AUTHORIZATION')
                ?: $this->request->server('REDIRECT_HTTP_AUTHORIZATION');
        }

        if (!is_string($header)) {
            return '';
        }

        $header = trim($header);
        if (preg_match('/^Bearer\s+(.+)$/i', $header, $matches) !== 1) {
            return '';
        }

        return trim($matches[1]);
    }
}
