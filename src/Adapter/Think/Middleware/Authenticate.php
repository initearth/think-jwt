<?php

declare(strict_types=1);

namespace Initearth\ThinkJwt\Adapter\Think\Middleware;

use Closure;
use Initearth\ThinkJwt\Adapter\Think\BearerTokenExtractor;
use Initearth\ThinkJwt\Adapter\ThinkResponse\ResponsiveJwtException;
use Initearth\ThinkJwt\Application\JwtService;
use Initearth\ThinkJwt\Enums\JwtErrorCode;
use think\Request;

final readonly class Authenticate
{
    public function __construct(private JwtService $service)
    {
    }

    public function handle(Request $request, Closure $next): mixed
    {
        $token = (new BearerTokenExtractor($request))->extract();
        if ($token === '') {
            throw ResponsiveJwtException::fromCode(JwtErrorCode::TokenMissing);
        }

        $result = $this->service->verify($token);
        if (!$result->code->isSuccess()) {
            throw ResponsiveJwtException::fromCode($result->code, $result->message);
        }

        $request->__set('auth', $result->data);

        return $next($request);
    }
}
