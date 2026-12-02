<?php

declare(strict_types=1);

namespace app\controller;

use Initearth\ThinkJwt\Adapter\ThinkResponse\ResultRenderer;
use Initearth\ThinkJwt\Application\JwtService;
use Initearth\ThinkJwt\Contracts\Result;
use think\Response as ThinkResponse;

final class Auth
{
    public function __construct(
        private JwtService $jwt,
        private ResultRenderer $renderer,
    ) {
    }

    public function issue(): ThinkResponse
    {
        return $this->render($this->jwt->issue('user-1', [
            'user_id'  => 12,
            'username' => 'initearth',
        ]));
    }

    public function verify(string $token): ThinkResponse
    {
        return $this->render($this->jwt->verify($token));
    }

    // 仅在 token_mode=access_refresh 时可用；access_only 下返回 401016。
    public function refresh(string $token): ThinkResponse
    {
        return $this->render($this->jwt->refresh($token));
    }

    public function revoke(string $token): ThinkResponse
    {
        return $this->render($this->jwt->revoke($token));
    }

    private function render(Result $result): ThinkResponse
    {
        return $this->renderer->render($result);
    }
}
