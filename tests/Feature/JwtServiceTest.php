<?php

declare(strict_types=1);

use Initearth\ThinkJwt\Application\JwtService;
use Initearth\ThinkJwt\Contracts\TokenManager;
use Initearth\ThinkJwt\Enums\JwtErrorCode;
use Initearth\ThinkJwt\ValueObject\AuthContext;
use Initearth\ThinkJwt\ValueObject\TokenPair;

test('maps an issued pair to a success result', function (): void {
    $pair   = new TokenPair('access-token', null, 'sid-1', 'user-1', 300);
    $tokens = $this->createMock(TokenManager::class);
    $tokens->expects($this->once())
        ->method('issue')
        ->with('user-1', ['user_id' => 12])
        ->willReturn($pair);

    $result = (new JwtService($tokens))->issue('user-1', ['user_id' => 12]);

    expect($result->successful)->toBeTrue()
        ->and($result->code)->toBe(JwtErrorCode::Success)
        ->and($result->data)->toHaveKey('access_token', 'access-token')
        ->and($result->data)->not->toHaveKey('refresh_token');
});

test('exposes claims on a successful verification', function (): void {
    $claims = $this->claims();
    $tokens = $this->createMock(TokenManager::class);
    $tokens->method('verify')->with('jwt-token')->willReturn(new AuthContext($claims, $claims->data));

    $result = (new JwtService($tokens))->verify('jwt-token');

    expect($result->claims)->toBe($claims)
        ->and($result->data)->toBe($claims->data);
});

test('reports a missing token before touching the domain', function (): void {
    $tokens = $this->createMock(TokenManager::class);
    $tokens->expects($this->never())->method('verify');

    $result = (new JwtService($tokens))->verify('');

    expect($result->code)->toBe(JwtErrorCode::TokenMissing)
        ->and($result->failed)->toBeTrue();
});
