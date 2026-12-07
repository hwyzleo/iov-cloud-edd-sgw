package net.hwyz.iov.cloud.edd.sgw.domain.model;

import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;
import java.time.Instant;
import com.fasterxml.jackson.annotation.JsonIgnore;
import net.hwyz.iov.cloud.edd.sgw.api.enums.AccessMode;
import net.hwyz.iov.cloud.edd.sgw.api.enums.CredentialRequirement;

import java.util.ArrayList;
import java.util.List;

/**
 * 认证授权策略。
 *
 * @author hwyz_leo
 */
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
public class AuthPolicy {

    private String policyCode;

    private String policyName;

    private String description;

    private AccessMode accessMode;

    /**
     * 凭据要求（EDD-SGW-DSN-CR-005）。
     * <p>
     * 字段默认 {@code TOKEN}：历史快照 JSON 不含该字段时按「仅令牌」处理，升级不改变既有路由行为；
     * 显式未知取值由仓储防御性解析为 {@code null}，发布校验 400、运行期 fail-closed 403。
     */
    @Builder.Default
    private CredentialRequirement credentialRequirement = CredentialRequirement.TOKEN;

    private List<String> allowedClientTypes;

    private List<String> requiredScopes;

    private List<String> requiredPermissions;

    private Boolean enabled;

    private Integer rowVersion;

    /** 创建者（管理查询字段；不进入配置快照） */
    @JsonIgnore
    private String createBy;

    /** 创建时间（管理查询字段；不进入配置快照） */
    @JsonIgnore
    private Instant createTime;

    /** 修改者（管理查询字段；不进入配置快照） */
    @JsonIgnore
    private String modifyBy;

    /** 修改时间（管理查询字段；不进入配置快照） */
    @JsonIgnore
    private Instant modifyTime;

    /**
     * 是否生效
     *
     * @return 是否启用
     */
    public boolean effective() {
        return Boolean.TRUE.equals(enabled);
    }

    /**
     * 是否要求数据面 AppKey 签名
     *
     * @return 是否要求签名
     */
    public boolean requiresSignature() {
        return credentialRequirement == CredentialRequirement.SIGNATURE
                || credentialRequirement == CredentialRequirement.TOKEN_AND_SIGNATURE;
    }

    /**
     * 是否要求 CIAM 令牌
     *
     * @return 是否要求令牌
     */
    public boolean requiresToken() {
        return credentialRequirement == CredentialRequirement.TOKEN
                || credentialRequirement == CredentialRequirement.TOKEN_AND_SIGNATURE;
    }

    /**
     * 归一化集合字段
     *
     * @return 自身
     */
    public AuthPolicy normalized() {
        allowedClientTypes = allowedClientTypes == null ? new ArrayList<>() : allowedClientTypes;
        requiredScopes = requiredScopes == null ? new ArrayList<>() : requiredScopes;
        requiredPermissions = requiredPermissions == null ? new ArrayList<>() : requiredPermissions;
        return this;
    }

}
