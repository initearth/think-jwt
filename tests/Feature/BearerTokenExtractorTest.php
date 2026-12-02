<?php

declare(strict_types=1);

use Initearth\ThinkJwt\Adapter\Think\BearerTokenExtractor;
use think\Request;

test('extracts the bearer token from the passed request', function (): void {
    $request = new Request();
    $request->withHeader(['authorization' => 'Bearer abc.def.ghi']);

    expect((new BearerTokenExtractor())->extract($request))->toBe('abc.def.ghi');
});

test('returns an empty string for a non bearer scheme', function (): void {
    $request = new Request();
    $request->withHeader(['authorization' => 'Basic abc.def.ghi']);

    expect((new BearerTokenExtractor())->extract($request))->toBe('');
});
