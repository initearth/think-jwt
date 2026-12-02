<?php

declare(strict_types=1);

namespace Initearth\ThinkJwt\Application;

use Initearth\ThinkJwt\Contracts\Result;
use Initearth\ThinkJwt\Contracts\TokenExtractor;
use Initearth\ThinkJwt\Contracts\TokenManager;
use Initearth\ThinkJwt\Enums\JwtErrorCode;
use Initearth\ThinkJwt\Exception\JwtException;
use Throwable;

final readonly class JwtService
{
    public function __construct(
        private TokenManager $tokens,
        private ?TokenExtractor $extractor = null,
    ) {
    }

    /**
     * @param array<string, mixed> $data
     */
    public function issue(string $subject, array $data = []): Result
    {
        $tokens = $this->tokens;

        return $this->run(static fn (): Result => Result::success(
            JwtErrorCode::Success,
            $tokens->issue($subject, $data)->toArray(),
        ));
    }

    public function verify(?string $token = null): Result
    {
        $token ??= $this->extractor?->extract() ?? '';
        if ($token === '') {
            return Result::failure(JwtErrorCode::TokenMissing);
        }

        $tokens = $this->tokens;

        return $this->run(static function () use ($tokens, $token): Result {
            $auth = $tokens->verify($token);

            return Result::success(
                JwtErrorCode::Success,
                $auth->data,
                claims: $auth->claims,
            );
        });
    }

    public function refresh(?string $token = null): Result
    {
        $token ??= $this->extractor?->extract() ?? '';
        if ($token === '') {
            return Result::failure(JwtErrorCode::TokenMissing);
        }

        $tokens = $this->tokens;

        return $this->run(static fn (): Result => Result::success(
            JwtErrorCode::TokenRefreshed,
            $tokens->refresh($token)->toArray(),
        ));
    }

    public function revoke(?string $token = null): Result
    {
        $token ??= $this->extractor?->extract() ?? '';
        if ($token === '') {
            return Result::failure(JwtErrorCode::TokenMissing);
        }

        return $this->run(function () use ($token): Result {
            $this->tokens->revoke($token);

            return Result::success(JwtErrorCode::TokenLoggedOut);
        });
    }

    /**
     * @param callable(): Result $operation
     */
    private function run(callable $operation): Result
    {
        try {
            return $operation();
        } catch (JwtException $e) {
            return Result::failure($e->errorCode, context: $e->getPrevious() ?? $e);
        } catch (Throwable $e) {
            return Result::failure(JwtErrorCode::UnexpectedError, context: $e);
        }
    }
}
