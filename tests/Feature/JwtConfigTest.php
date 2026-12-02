<?php

declare(strict_types=1);

use Initearth\ThinkJwt\Config\JwtConfig;
use Initearth\ThinkJwt\Enums\AtomicClaimDriverType;
use Initearth\ThinkJwt\Enums\TokenMode;
use Initearth\ThinkJwt\Exception\JwtException;

test('builds a typed config from the published shape', function (): void {
    $config = JwtConfig::fromArray($this->configArray());

    expect($config->mode)->toBe(TokenMode::AccessOnly)
        ->and($config->refreshEnabled)->toBeFalse()
        ->and($config->atomicClaimDriver)->toBe(AtomicClaimDriverType::PhpRedis)
        ->and($config->keys->active->id)->toBe('main')
        ->and($config->keys->active->symmetric)->toBeTrue();
});

test('rejects invalid ttl relationships in refresh mode', function (): void {
    expect(fn (): JwtConfig => JwtConfig::fromArray($this->configArray([
        'token_mode'  => 'access_refresh',
        'refresh_ttl' => 60,
    ])))->toThrow(JwtException::class);
});

test('rejects an unsupported atomic claim driver at the boundary', function (): void {
    expect(fn (): JwtConfig => JwtConfig::fromArray($this->configArray([
        'atomic_claim_driver' => 'file',
    ])))->toThrow(JwtException::class);
});
