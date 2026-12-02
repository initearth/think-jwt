<?php

declare(strict_types=1);

namespace app\controller;

use Initearth\ThinkJwt\Adapter\Think\Facade\Jwt;
use Initearth\ThinkJwt\Adapter\ThinkResponse\ResultRenderer;
use Initearth\ThinkJwt\Contracts\Result;
use think\Response as ThinkResponse;

final class Auth
{
    public function issue(): ThinkResponse
    {
        return $this->render(Jwt::issue('user-1', [
            'user_id'  => 12,
            'username' => 'initearth',
        ]));
    }

    public function verify(): ThinkResponse
    {
        return $this->render(Jwt::verify());
    }

    public function refresh(): ThinkResponse
    {
        return $this->render(Jwt::refresh());
    }

    public function revoke(): ThinkResponse
    {
        return $this->render(Jwt::revoke());
    }

    private function render(Result $result): ThinkResponse
    {
        $renderer = app(ResultRenderer::class);
        if (!$renderer instanceof ResultRenderer) {
            throw new \LogicException('Unable to resolve ResultRenderer.');
        }

        return $renderer->render($result);
    }
}
