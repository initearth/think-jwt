<?php

declare(strict_types=1);

namespace Initearth\ThinkJwt\Adapter\Think\Middleware;

use Closure;
use Initearth\ThinkJwt\Adapter\ThinkResponse\ResponsiveJwtException;
use Initearth\ThinkJwt\Application\JwtService;
use Initearth\ThinkJwt\Contracts\TokenExtractor;
use Initearth\ThinkJwt\Enums\JwtErrorCode;
use LogicException;
use think\Request;

final readonly class Authenticate
{
    public function __construct(
        private JwtService $service,
        private TokenExtractor $extractor,
    ) {
    }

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

        $response = $next($request);
        if (!is_object($response)) {
            throw new LogicException('JWT middleware expects the next handler to return an object.');
        }

        return $response;
    }
}
