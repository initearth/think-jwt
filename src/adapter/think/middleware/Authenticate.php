<?php

declare(strict_types=1);

namespace Initearth\ThinkJwt\adapter\think\middleware;

use Closure;
use Initearth\ThinkJwt\adapter\thinkresponse\ResponsiveJwtException;
use Initearth\ThinkJwt\application\JwtService;
use Initearth\ThinkJwt\contract\TokenExtractor;
use think\Request;

final readonly class Authenticate
{
    public function __construct(
        private JwtService $service,
        private TokenExtractor $extractor,
    ) {
    }

    /**
     * @param Closure(Request): object $next
     */
    public function handle(Request $request, Closure $next): object
    {
        $result = $this->service->verify($this->extractor->extract($request));
        if (!$result->successful) {
            throw ResponsiveJwtException::fromCode($result->code, $result->message);
        }

        $request->__set('auth', $result->data);
        if ($result->claims !== null) {
            $request->__set('jwtClaims', $result->claims);
        }

        return $next($request);
    }
}
