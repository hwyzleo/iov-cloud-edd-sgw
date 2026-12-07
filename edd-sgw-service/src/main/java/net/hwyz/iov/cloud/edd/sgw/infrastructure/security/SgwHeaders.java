package net.hwyz.iov.cloud.edd.sgw.infrastructure.security;

/**
 * 网关自有请求头常量（EDD-SGW-DSN-CR-002）。
 * <p>
 * 仅由网关产生并在转发前重新写入，入站同名头一律删除，调用方无法伪造。
 *
 * @author hwyz_leo
 */
public final class SgwHeaders {

    /**
     * 身份来源标记头：描述转发头中的身份信息来自已验证令牌还是客户端声明
     */
    public static final String IDENTITY_SOURCE = "X-Identity-Source";

    /**
     * 身份来源：来自已验签 CIAM 令牌声明
     */
    public static final String IDENTITY_SOURCE_CIAM = "CIAM";

    /**
     * 身份来源：来自客户端声明，下游不得作为可信身份使用
     */
    public static final String IDENTITY_SOURCE_DECLARED = "DECLARED";

    /**
     * 幂等键（EDD-SGW-DSN-CR-003）。
     * <p>
     * 属调用方业务语义（同一意图的传输重试），网关必须原样透传：不参与可信头清洗、
     * 不参与身份推导、也不因访问模式不同而被删除。
     */
    public static final String IDEMPOTENCY_KEY = "Idempotency-Key";

    /**
     * 数据面 APP 签名头（EDD-SGW-DSN-CR-005）。
     * <p>
     * 与 {@code X-Internal-*} 隔离：独立头名、独立密钥来源、独立 nonce 键空间；
     * 验签后按受信头规则剔除，不向下游透传。
     */
    public static final String APP_ID = "X-App-Id";

    public static final String APP_TIMESTAMP = "X-App-Timestamp";

    public static final String APP_NONCE = "X-App-Nonce";

    public static final String APP_SIGNATURE = "X-App-Signature";

    private SgwHeaders() {
    }

}
