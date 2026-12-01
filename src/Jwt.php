<?php

declare(strict_types=1);

namespace think;

use DomainException;
use Firebase\JWT\BeforeValidException;
use Firebase\JWT\ExpiredException;
use Firebase\JWT\Key;
use Firebase\JWT\SignatureInvalidException;
use Initearth\ThinkResponse\Contracts\Formatter as FormatterContract;
use Initearth\ThinkResponse\Support\Formatter;
use InvalidArgumentException;
use Throwable;
use UnexpectedValueException;
use think\Container;
use think\Enums\JwtErrorCode;
use think\Exception\JwtException;
use think\Request;

class Jwt
{
    private const int DEFAULT_TTL = 604800; // 7 天
    private const int DEFAULT_REFRESH_THRESHOLD = 36000; // 10 小时
    private const int MIN_SECRET_LENGTH = 32;

    protected array $cfg = [];
    protected string $secret = '';
    protected int $ttl = self::DEFAULT_TTL;
    protected int $refreshThreshold = self::DEFAULT_REFRESH_THRESHOLD;

    /**
     * 根据配置文件设置相关参数。
     *
     * $config 不为空时优先使用传入配置，便于在无框架环境下测试。
     */
    public function __construct(mixed $config = null)
    {
        if ($config === null) {
            try {
                $config = function_exists('config') ? config('jwt') : null;
            } catch (Throwable $e) {
                throw new JwtException(JwtErrorCode::DomainConfigError, '', $e);
            }
        }

        if ($config !== null && !is_array($config)) {
            throw new JwtException(JwtErrorCode::DomainConfigError);
        }
        $this->cfg = $config ?? [];

        $secret = $this->cfg['secret'] ?? '';
        if (!is_string($secret) && !is_int($secret) && !is_float($secret)) {
            throw new JwtException(JwtErrorCode::DomainConfigError);
        }
        $this->secret = (string) $secret;

        if ($this->secret === '') {
            throw new JwtException(JwtErrorCode::SecretMissing);
        }
        if (strlen($this->secret) < self::MIN_SECRET_LENGTH) {
            throw new JwtException(JwtErrorCode::SecretTooShort);
        }

        // 新版配置优先，同时兼容旧的 exp（刷新阈值）/ refresh（令牌有效期）命名。
        $this->refreshThreshold = $this->positiveInt(
            $this->cfg['refresh_threshold'] ?? $this->cfg['exp'] ?? null,
            self::DEFAULT_REFRESH_THRESHOLD
        );
        $this->ttl = $this->positiveInt(
            $this->cfg['ttl'] ?? $this->cfg['refresh'] ?? null,
            self::DEFAULT_TTL
        );

        if ($this->refreshThreshold >= $this->ttl) {
            throw new JwtException(JwtErrorCode::DomainConfigError);
        }
    }

    /**
     * 签发令牌。
     *
     * JWT 的 exp 声明使用 ttl；refresh_threshold 是应用层要求刷新的阈值，不写入标准声明。
     *
     * @throws JwtException
     */
    public function getToken(array $data = []): string
    {
        try {
            $now = time();
            $jwtId = $this->Random();
            $payload = [
                'nbf'     => $now,
                'exp'     => $now + $this->ttl,
                'jwt_ide' => $jwtId,
                'data'    => $data,
            ];

            return \Firebase\JWT\JWT::encode($payload, $this->secret, 'HS256', $jwtId);
        } catch (Throwable $e) {
            throw new JwtException(JwtErrorCode::EncryptError, '', $e);
        }
    }

    /**
     * 校验令牌，返回 think-response 标准结构。
     */
    public function Check(string $token = ''): array
    {
        try {
            $arr = $this->Parse($token, 1);

            if (time() - $arr['nbf'] >= $this->refreshThreshold) {
                throw new JwtException(JwtErrorCode::TokenNeedsRefresh);
            }

            return $this->result(JwtErrorCode::Success, '', $arr['data']);
        } catch (Throwable $e) {
            return $this->failureResult($e);
        }
    }

    /**
     * 刷新令牌，旧令牌标识加入黑名单。
     */
    public function Refresh(string $token = ''): array
    {
        try {
            $arr = $this->Parse($token, 1);
            $this->AddBlacklist($arr['jwt_ide']);

            return $this->result(JwtErrorCode::TokenRefreshed, '', $this->getToken($arr['data']));
        } catch (Throwable $e) {
            return $this->failureResult($e);
        }
    }

    /**
     * 注销令牌，标识加入黑名单。
     */
    public function Logout(string $token = ''): array
    {
        try {
            $arr = $this->Parse($token, 1);
            $this->AddBlacklist($arr['jwt_ide']);

            return $this->result(JwtErrorCode::TokenLoggedOut);
        } catch (Throwable $e) {
            return $this->failureResult($e);
        }
    }

    /**
     * 解码并验证令牌。
     *
     * @param int $type 0 返回 data，1 返回完整载荷
     * @throws JwtException
     */
    public function Parse(string $token = '', int $type = 0): mixed
    {
        if ($token === '') {
            throw new JwtException(JwtErrorCode::TokenMissing);
        }

        try {
            $tokenObj = \Firebase\JWT\JWT::decode($token, new Key($this->secret, 'HS256'));
        } catch (SignatureInvalidException $e) {
            throw new JwtException(JwtErrorCode::SignatureInvalid, '', $e);
        } catch (ExpiredException $e) {
            throw new JwtException(JwtErrorCode::TokenExpired, '', $e);
        } catch (BeforeValidException $e) {
            throw new JwtException(JwtErrorCode::TokenNotYetValid, '', $e);
        } catch (InvalidArgumentException $e) {
            throw new JwtException(JwtErrorCode::SecretMissing, '', $e);
        } catch (DomainException $e) {
            throw $this->decodeError(JwtErrorCode::TokenDomain, $e);
        } catch (UnexpectedValueException $e) {
            throw $this->decodeError(JwtErrorCode::InvalidToken, $e);
        }

        if (!$this->isValidPayload($tokenObj)) {
            throw new JwtException(JwtErrorCode::PayloadInvalid);
        }

        if ($this->InBlacklist($tokenObj->jwt_ide) === true) {
            throw new JwtException(JwtErrorCode::TokenLogout);
        }

        $result = $this->objectToArray($tokenObj);

        return $type === 0 ? $result['data'] : $result;
    }

    /**
     * 按 JWT 库异常消息区分算法、kid 与通用解码错误。
     */
    protected function decodeError(JwtErrorCode $default, Throwable $e): JwtException
    {
        $message = strtolower($e->getMessage());

        if (str_contains($message, '"kid"') || str_contains($message, 'kid ')) {
            return new JwtException(JwtErrorCode::TokenKeyIdInvalid, '', $e);
        }

        if (str_contains($message, 'algorithm')) {
            return new JwtException(JwtErrorCode::TokenAlgorithmInvalid, '', $e);
        }

        return new JwtException($default, '', $e);
    }

    /**
     * 校验载荷结构与类型，避免 Check() 读取未定义字段。
     */
    protected function isValidPayload(mixed $payload): bool
    {
        if (!is_object($payload)
            || !property_exists($payload, 'data')
            || !property_exists($payload, 'jwt_ide')
            || !is_string($payload->jwt_ide)
            || preg_match('/^[A-Za-z0-9_-]{1,128}$/', $payload->jwt_ide) !== 1
            || !property_exists($payload, 'nbf')
            || !is_int($payload->nbf)
            || !property_exists($payload, 'exp')
            || !is_int($payload->exp)
            || $payload->exp <= $payload->nbf) {
            return false;
        }

        return true;
    }

    /**
     * 获取请求头中的 Authorization 字段，严格提取 Bearer 令牌。
     */
    public function getRequestHeaders(): string
    {
        $header = $_SERVER['HTTP_AUTHORIZATION'] ?? '';
        if ($header === '') {
            $header = $_SERVER['REDIRECT_HTTP_AUTHORIZATION'] ?? '';
        }

        return $this->extractBearerToken($header);
    }

    /**
     * 从 Request 对象中提取 Bearer 令牌。
     */
    public function getRequestToken(Request $request): string
    {
        $authorization = $request->header('authorization') ?: $this->getFromAltHeaders($request);

        return $this->extractBearerToken($authorization);
    }

    /**
     * 从备用请求头中获取认证信息。
     */
    protected function getFromAltHeaders(Request $request): mixed
    {
        return $request->header('HTTP_AUTHORIZATION') ?: $request->header('REDIRECT_HTTP_AUTHORIZATION');
    }

    /**
     * 从 Authorization 头中严格提取 Bearer 令牌。
     */
    protected function extractBearerToken(mixed $header): string
    {
        $header = trim((string) $header);
        if ($header === '' || preg_match('/^Bearer\s+(.+)$/i', $header, $matches) !== 1) {
            return '';
        }

        return trim($matches[1]);
    }

    /**
     * 从客户端请求中获取令牌：优先 $_SERVER，再回退到容器中的 Request。
     */
    public function getClientToken(): string
    {
        $token = $this->getRequestHeaders();
        if ($token !== '') {
            return $token;
        }

        try {
            $container = Container::getInstance();
            if ($container->bound('request')) {
                $request = $container->make('request');
                if ($request instanceof Request) {
                    return $this->getRequestToken($request);
                }
            }
        } catch (Throwable) {
            // 无框架容器或容器不可用时保持空字符串
        }

        return '';
    }

    /**
     * 检查 JWT 标识是否在黑名单中。
     */
    protected function InBlacklist(string $jwt_ide = ''): bool
    {
        try {
            return (bool) $this->cacheGet($this->blacklistKey($jwt_ide));
        } catch (Throwable $e) {
            throw new JwtException(JwtErrorCode::CacheError, '', $e);
        }
    }

    /**
     * 将 JWT 标识加入黑名单，缓存时长等于令牌有效期。
     */
    protected function AddBlacklist(string $jwt_ide = ''): bool
    {
        try {
            $this->cachePut($this->blacklistKey($jwt_ide), 1, $this->ttl);
        } catch (Throwable $e) {
            throw new JwtException(JwtErrorCode::CacheError, '', $e);
        }

        return true;
    }

    protected function blacklistKey(string $jwt_ide): string
    {
        return 'jwt:blacklist:' . $jwt_ide;
    }

    protected function cacheGet(string $key): mixed
    {
        return cache($key);
    }

    protected function cachePut(string $key, mixed $value, int $ttl): void
    {
        cache($key, $value, $ttl);
    }

    /**
     * 构造 initearth/think-response 标准返回结构。
     *
     * @return array{status:string,code:int,message:string,data:mixed,error:mixed}
     */
    protected function result(JwtErrorCode $errorCode, string $message = '', mixed $data = ''): array
    {
        return $this->formatter()->format(
            $data,
            $message !== '' ? $message : $errorCode->message(),
            $errorCode->value,
            null,
            !$errorCode->isSuccess()
        );
    }

    /**
     * 已知错误透传业务消息，未知异常统一使用安全消息，避免泄露底层细节。
     */
    protected function failureResult(Throwable $e): array
    {
        if ($e instanceof JwtException) {
            return $this->result($e->errorCode(), $e->getMessage());
        }

        return $this->result(JwtErrorCode::UnexpectedError);
    }

    /**
     * 使用固定 Formatter，避免应用全局字段配置改变 Check/Refresh/Logout 的返回契约。
     */
    protected function formatter(): FormatterContract
    {
        return new Formatter([
            'enum'     => JwtErrorCode::class,
            'messages' => JwtErrorCode::messages(),
        ]);
    }

    private function positiveInt(mixed $value, int $default): int
    {
        if (is_int($value) || (is_string($value) && ctype_digit($value))) {
            $number = (int) $value;
            if ($number > 0) {
                return $number;
            }
        }

        return $default;
    }

    /**
     * 生成指定长度的随机十六进制字符串。
     *
     * @throws JwtException
     */
    public function Random(int $length = 16): string
    {
        $length = max(1, $length);

        try {
            return substr(bin2hex(random_bytes((int) ceil($length / 2))), 0, $length);
        } catch (Throwable $e) {
            throw new JwtException(JwtErrorCode::EncryptError, '', $e);
        }
    }

    /**
     * 递归地将对象转换为数组。
     */
    public function objectToArray(mixed $obj): mixed
    {
        if (!is_array($obj) && !is_object($obj)) {
            return $obj;
        }

        $arr = [];
        $_arr = is_object($obj) ? get_object_vars($obj) : $obj;
        foreach ($_arr as $key => $val) {
            $arr[$key] = (is_array($val) || is_object($val)) ? self::objectToArray($val) : $val;
        }

        return $arr;
    }
}
