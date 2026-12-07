package net.hwyz.iov.cloud.edd.sgw.infrastructure.security;

import net.hwyz.iov.cloud.edd.sgw.common.SgwErrorCode;
import net.hwyz.iov.cloud.edd.sgw.common.SgwException;

/**
 * APP 请求签名失败异常（EDD-SGW-DSN-CR-005）。
 * <p>
 * 对外统一收敛为 {@code SGW-401002}；拒绝原因仅用于指标与脱敏审计，不进入响应体。
 *
 * @author hwyz_leo
 */
public class AppSignatureException extends SgwException {

    private final RejectReason rejectReason;

    public AppSignatureException(String message, RejectReason rejectReason) {
        super(SgwErrorCode.APP_SIGNATURE_INVALID, message);
        this.rejectReason = rejectReason;
    }

    public RejectReason rejectReason() {
        return rejectReason;
    }

}
