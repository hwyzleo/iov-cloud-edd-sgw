package net.hwyz.iov.cloud.edd.sgw.domain;

import net.hwyz.iov.cloud.edd.sgw.api.enums.CredentialRequirement;
import net.hwyz.iov.cloud.edd.sgw.common.Json;
import net.hwyz.iov.cloud.edd.sgw.domain.model.AuthPolicy;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * 认证策略快照兼容性测试（EDD-SGW-DSN-CR-005 §12.6）。
 * <p>
 * V5 之前发布的快照不含 {@code credentialRequirement}：必须按 TOKEN 处理，升级不得让历史版本全量 403；
 * 显式未知取值必须反序列化失败（快照激活失败），绝不静默降级。
 *
 * @author hwyz_leo
 */
class AuthPolicySnapshotCompatibilityTest {

    @Test
    @DisplayName("历史快照缺失凭据要求时按 TOKEN 处理")
    void legacySnapshotDefaultsToToken() {
        AuthPolicy policy = Json.read(
                "{\"policyCode\":\"sgw-mobile-user\",\"accessMode\":\"AUTHENTICATED\",\"enabled\":true}",
                AuthPolicy.class);

        assertThat(policy.getCredentialRequirement()).isEqualTo(CredentialRequirement.TOKEN);
        assertThat(policy.requiresSignature()).isFalse();
        assertThat(policy.requiresToken()).isTrue();
    }

    @Test
    @DisplayName("显式未知凭据要求反序列化失败（fail-closed）")
    void unknownSnapshotValueFailsDeserialization() {
        assertThatThrownBy(() -> Json.read(
                "{\"policyCode\":\"p\",\"credentialRequirement\":\"FUTURE_REQUIREMENT\"}",
                AuthPolicy.class))
                .isInstanceOf(IllegalStateException.class);
    }

    @Test
    @DisplayName("仅签名策略不要求令牌，令牌 + 签名需要两者")
    void requirementHelpers() {
        AuthPolicy signature = AuthPolicy.builder()
                .credentialRequirement(CredentialRequirement.SIGNATURE)
                .build();
        assertThat(signature.requiresSignature()).isTrue();
        assertThat(signature.requiresToken()).isFalse();

        AuthPolicy both = AuthPolicy.builder()
                .credentialRequirement(CredentialRequirement.TOKEN_AND_SIGNATURE)
                .build();
        assertThat(both.requiresSignature()).isTrue();
        assertThat(both.requiresToken()).isTrue();
    }

}
