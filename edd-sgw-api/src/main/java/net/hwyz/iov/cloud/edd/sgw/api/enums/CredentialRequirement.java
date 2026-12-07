package net.hwyz.iov.cloud.edd.sgw.api.enums;

/**
 * 路由凭据要求（EDD-SGW-DSN-CR-005）。
 * <p>
 * 与「路由是否受保护」{@link AccessMode} 正交：只描述已认证路由需要哪些凭据。
 * 仅 {@code AUTHENTICATED} 路由可声明 {@link #SIGNATURE} 或 {@link #TOKEN_AND_SIGNATURE}；
 * {@code ANONYMOUS} / {@code INTERNAL} 声明签名要求属校验错误（{@code SGW-400001}）。
 * <p>
 * 未知取值一律 fail-closed：运行时 {@code SGW-403001}，管理端收敛为 {@code SGW-400001}，
 * 绝不回落为「仅令牌」或匿名。
 *
 * @author hwyz_leo
 */
public enum CredentialRequirement {

    /** 仅 CIAM 令牌（默认，向后兼容既有策略） */
    TOKEN,
    /** 仅 AppKey 签名（不注入受信身份头，AppId 仅用于验签与审计） */
    SIGNATURE,
    /** AppKey 签名 + CIAM 令牌（先验签，再验令牌） */
    TOKEN_AND_SIGNATURE

}
