<?php

declare(strict_types=1);

namespace Initearth\ThinkJwt\domain;

use Initearth\ThinkJwt\enum\Algorithm;
use Initearth\ThinkJwt\enum\JwtErrorCode;
use Initearth\ThinkJwt\exception\JwtException;
use Initearth\ThinkJwt\valueobject\TokenHeader;
use JsonException;

final readonly class HeaderInspector
{
    public function inspect(string $token): TokenHeader
    {
        $parts = explode('.', $token);
        if (count($parts) !== 3) {
            throw JwtException::of(JwtErrorCode::InvalidToken);
        }

        $raw = base64_decode(strtr($parts[0], '-_', '+/'), true);
        if ($raw === false) {
            throw JwtException::of(JwtErrorCode::InvalidToken);
        }

        try {
            $header = json_decode($raw, true, 512, JSON_THROW_ON_ERROR);
        } catch (JsonException $e) {
            throw JwtException::of(JwtErrorCode::InvalidToken, $e);
        }

        if (!is_array($header)) {
            throw JwtException::of(JwtErrorCode::InvalidToken);
        }

        $algorithm = Algorithm::tryFrom(is_string($header['alg'] ?? null) ? $header['alg'] : '');
        if ($algorithm === null) {
            throw JwtException::of(JwtErrorCode::TokenAlgorithmInvalid);
        }

        $keyId = $header['kid'] ?? null;
        if (!is_string($keyId) || $keyId === '') {
            throw JwtException::of(JwtErrorCode::TokenKeyIdInvalid);
        }

        return new TokenHeader($algorithm, $keyId);
    }
}
