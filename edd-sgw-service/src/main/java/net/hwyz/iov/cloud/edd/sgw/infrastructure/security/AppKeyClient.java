package net.hwyz.iov.cloud.edd.sgw.infrastructure.security;

import reactor.core.publisher.Mono;

import java.time.Instant;

/**
 * SEC-CIAM AppKey 查询客户端（EDD-SGW-DSN-CR-005 §12.3）。
 * <p>
 * 对齐 SEC-CIAM-DSN-CR-010 §15.4 的实际契约：按 AppId 查询当前活跃 Secret
 * （{@code GET /api/service/app-key/v1/{appId}/secret}），单条返回，不使用统一 ApiResponse 信封。
 * 不存在/已过期/已吊销视为「无可用密钥」（{@link Mono#empty()}），
 * 其余失败（托管不可用、调用方未授权、传输错误）必须显式失败，由缓存层按容忍时限 fail-closed。
 *
 * @author hwyz_leo
 */
public interface AppKeyClient {

    /**
     * 查询 AppId 当前活跃 Secret
     *
     * @param appId AppId
     * @return 活跃密钥；不存在/已过期/已吊销时为空
     */
    Mono<AppKeySecret> findSecret(String appId);

    /**
     * 当前活跃密钥
     *
     * @param appId         AppId
     * @param secret        明文 Secret（只在内存中使用，禁止落日志）
     * @param secretVersion Secret 版本（轮换递增）
     * @param expiresAt     Secret 到期时刻，可空
     */
    record AppKeySecret(String appId, String secret, Integer secretVersion, Instant expiresAt) {
    }

}
