package net.hwyz.iov.cloud.edd.sgw.api.enums;

/**
 * 路由访问模式。
 * <p>
 * 内部服务间的调用全部经 Nacos + Feign 直连各微服务，不经过服务网关，
 * 因此网关侧不存在「内部服务域」访问模式（EDD-SGW-DSN-CR-003【设计纠错】）。
 * <p>
 * {@code access_mode} 在策略上为必填：为空或未知取值一律 fail-closed（{@code SGW-403001}），
 * 不会回落为匿名；管理端提交未知取值由管理接口收敛为 400 {@code SGW-400001}。
 * <p>
 * 三种模式的区别（EDD-SGW-DSN-CR-006）：
 * <ul>
 *     <li>{@link #ANONYMOUS}：不携带令牌的语义，任何 {@code Authorization} 都不验签；</li>
 *     <li>{@link #AUTHENTICATED}：必须携带有效令牌，缺失即 401；</li>
 *     <li>{@link #OPTIONAL}：同一路由双向语义——「无 Bearer」等价匿名，「带 Bearer」必须验签成功，
 *     验签失败一律 401 {@code SGW-401001}，<b>不降级为匿名</b>（防带坏令牌绕过认证）。</li>
 * </ul>
 * {@code OPTIONAL} 仅适用于内容型双向语义路由，车控/敏感前缀严禁使用；它不属于「内部服务域」，
 * 也不建立签名凭据维度（{@code credentialRequirement} 只能是 {@code TOKEN}）。
 *
 * @author hwyz_leo
 */
public enum AccessMode {

    /** 匿名访问（无令牌，仍剔除伪造受信头，身份来源标记为 DECLARED） */
    ANONYMOUS,
    /** 需要认证（CIAM 令牌验签 + 客户端类型/scope/权限点校验） */
    AUTHENTICATED,
    /**
     * 可选认证（EDD-SGW-DSN-CR-006）：无 Bearer 按匿名处理，带 Bearer 必须验签成功，失败不降级
     */
    OPTIONAL

}
