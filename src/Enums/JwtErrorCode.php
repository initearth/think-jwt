<?php

declare(strict_types=1);

namespace think\Enums;

use Initearth\enum\think\support\traits\EnumEnhance;

enum JwtErrorCode: int
{
    use EnumEnhance;

    case Success              = 200000;
    case TokenRefreshed       = 200102;
    case TokenLoggedOut       = 200103;
    case InvalidToken         = 401001;
    case SignatureInvalid     = 401002;
    case TokenNotYetValid     = 401003;
    case PayloadInvalid       = 401004;
    case TokenMissing         = 401005;
    case TokenNeedsRefresh    = 401006;
    case TokenExpired         = 401007;
    case TokenLogout          = 401008;
    case TokenDomain          = 401009;
    case TokenAlgorithmInvalid = 401010;
    case TokenKeyIdInvalid    = 401011;
    case EncryptError         = 500100;
    case SecretMissing        = 500101;
    case DomainConfigError    = 500102;
    case UnexpectedError      = 500103;
    case SecretTooShort       = 500104;
    case CacheError           = 500105;

    public function isSuccess(): bool
    {
        return match ($this) {
            self::Success, self::TokenRefreshed, self::TokenLoggedOut => true,
            default => false,
        };
    }

    public function message(): string
    {
        return self::messages()[$this->value] ?? '认证失败';
    }

    /**
     * @return array<int, string>
     */
    public static function messages(): array
    {
        return [
            self::Success->value               => '操作成功',
            self::TokenRefreshed->value        => '刷新令牌成功',
            self::TokenLoggedOut->value        => '注销令牌成功',
            self::InvalidToken->value          => '令牌格式异常',
            self::SignatureInvalid->value      => '签名无效',
            self::TokenNotYetValid->value      => '令牌尚未生效',
            self::PayloadInvalid->value        => '令牌载荷缺少必要字段',
            self::TokenMissing->value          => '未提供令牌',
            self::TokenNeedsRefresh->value     => '令牌需要刷新',
            self::TokenExpired->value          => '令牌已过期',
            self::TokenLogout->value           => '令牌已注销',
            self::TokenDomain->value           => '令牌声明不被接受',
            self::TokenAlgorithmInvalid->value => '令牌算法不被接受',
            self::TokenKeyIdInvalid->value     => '令牌密钥标识无效',
            self::EncryptError->value          => '令牌签发失败',
            self::SecretMissing->value         => '未配置 JWT 密钥',
            self::DomainConfigError->value     => 'JWT 服务端配置异常',
            self::UnexpectedError->value       => '认证处理异常',
            self::SecretTooShort->value        => 'JWT 密钥长度不足（至少 32 字节）',
            self::CacheError->value            => '黑名单缓存异常',
        ];
    }
}
