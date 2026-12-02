<?php

declare(strict_types=1);

namespace Initearth\ThinkJwt\Enums;

use Initearth\ThinkEnum\Support\Contracts\EnhancedEnum;
use Initearth\ThinkEnum\Support\Contracts\TranslationProvider;
use Initearth\ThinkEnum\Support\I18n\TranslationProviderRegistry;
use Initearth\ThinkEnum\Support\Key\EnumTranslationKey;
use Initearth\ThinkEnum\Support\Traits\EnumEnhance;
use Initearth\ThinkResponse\Contracts\DescribedEnum;
use Initearth\ThinkResponse\Enums\ResponseStatus;
use Initearth\ThinkResponse\Support\ResponseCode as ResponseCodeSupport;
use Initearth\ThinkJwt\Contracts\ResponseCode;

enum JwtErrorCode: int implements ResponseCode, EnhancedEnum, DescribedEnum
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
    case TokenExpired         = 401006;
    case TokenLogout          = 401007;
    case TokenDomain          = 401008;
    case TokenAlgorithmInvalid = 401009;
    case TokenKeyIdInvalid    = 401010;
    case TokenTypeInvalid     = 401011;
    case SessionRevoked       = 401012;
    case RefreshTokenReused   = 401013;
    case IssuerInvalid        = 401014;
    case AudienceInvalid      = 401015;
    case RefreshDisabled      = 401016;
    case TokenModeInvalid     = 401017;

    case EncryptError         = 500100;
    case KeyInvalid           = 500101;
    case ConfigInvalid        = 500102;
    case UnexpectedError      = 500103;
    case CacheError           = 500104;

    public function code(): int
    {
        return $this->value;
    }

    public function httpStatus(): int
    {
        return ResponseCodeSupport::httpStatus($this);
    }

    public function status(): ResponseStatus
    {
        return ResponseCodeSupport::status($this);
    }

    public function isSuccess(): bool
    {
        return $this->status() === ResponseStatus::Success;
    }

    public function responseDescription(string $locale = 'enums'): string
    {
        return $this->description($locale);
    }

    protected function translationProvider(): TranslationProvider
    {
        $delegate = TranslationProviderRegistry::get();

        return new class($delegate) implements TranslationProvider {
            public function __construct(private readonly TranslationProvider $delegate)
            {
            }

            public function translate(string $key): ?string
            {
                $translated = $this->delegate->translate($key);
                if ($translated !== null) {
                    return $translated;
                }

                $needle = '.' . JwtErrorCode::class . '.';
                $position = strpos($key, $needle);
                if ($position === false) {
                    return null;
                }

                $group = substr($key, 0, $position);
                if ($group !== JwtErrorCode::DEFAULT_LOCALIZATION_GROUP) {
                    return null;
                }

                foreach (JwtErrorCode::cases() as $case) {
                    if (EnumTranslationKey::forCase($case, $group) !== $key) {
                        continue;
                    }

                    return JwtErrorCode::messages()[$case->value] ?? null;
                }

                return null;
            }

            public function cacheKey(): string
            {
                return 'jwt-builtin|' . $this->delegate->cacheKey();
            }
        };
    }

    /**
     * 内置兜底文案，应用可通过 enums 语言包覆盖。
     *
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
            self::PayloadInvalid->value        => '令牌载荷无效',
            self::TokenMissing->value          => '未提供令牌',
            self::TokenExpired->value          => '令牌已过期',
            self::TokenLogout->value           => '令牌已注销',
            self::TokenDomain->value           => '令牌声明不被接受',
            self::TokenAlgorithmInvalid->value => '令牌算法不被接受',
            self::TokenKeyIdInvalid->value     => '令牌密钥标识无效',
            self::TokenTypeInvalid->value      => '令牌类型不匹配',
            self::SessionRevoked->value        => '会话已失效',
            self::RefreshTokenReused->value    => '刷新令牌已被使用',
            self::IssuerInvalid->value         => '令牌签发者不被接受',
            self::AudienceInvalid->value       => '令牌受众不被接受',
            self::RefreshDisabled->value       => '当前令牌模式不支持刷新',
            self::TokenModeInvalid->value      => '令牌模式不匹配',
            self::EncryptError->value          => '令牌签发失败',
            self::KeyInvalid->value            => 'JWT 密钥配置无效',
            self::ConfigInvalid->value         => 'JWT 服务端配置异常',
            self::UnexpectedError->value       => '认证处理异常',
            self::CacheError->value            => '令牌存储异常',
        ];
    }
}
