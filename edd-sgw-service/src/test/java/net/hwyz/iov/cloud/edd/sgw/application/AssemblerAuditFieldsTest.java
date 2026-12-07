package net.hwyz.iov.cloud.edd.sgw.application;

import net.hwyz.iov.cloud.edd.sgw.api.vo.response.AuthPolicyResponse;
import net.hwyz.iov.cloud.edd.sgw.api.vo.response.CanaryPolicyResponse;
import net.hwyz.iov.cloud.edd.sgw.api.vo.response.TrafficPolicyResponse;
import net.hwyz.iov.cloud.edd.sgw.domain.model.AuthPolicy;
import net.hwyz.iov.cloud.edd.sgw.domain.model.CanaryPolicy;
import net.hwyz.iov.cloud.edd.sgw.domain.model.TrafficPolicy;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Instant;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * 策略响应审计字段映射测试（管理端列表“修改时间”列）。
 *
 * @author hwyz_leo
 */
class AssemblerAuditFieldsTest {

    @Test
    @DisplayName("三类策略响应均携带创建/修改审计字段")
    void responsesCarryAuditFields() {
        Instant created = Instant.parse("2026-12-01T00:00:00Z");
        Instant modified = Instant.parse("2026-12-07T00:00:00Z");

        AuthPolicyResponse auth = Assembler.toResponse(AuthPolicy.builder().policyCode("a")
                .createBy("creator").createTime(created).modifyBy("editor").modifyTime(modified).build());
        TrafficPolicyResponse traffic = Assembler.toResponse(TrafficPolicy.builder().policyCode("t")
                .createBy("creator").createTime(created).modifyBy("editor").modifyTime(modified).build());
        CanaryPolicyResponse canary = Assembler.toResponse(CanaryPolicy.builder().policyCode("c")
                .createBy("creator").createTime(created).modifyBy("editor").modifyTime(modified).build());

        assertThat(auth.getModifyTime()).isEqualTo(modified);
        assertThat(auth.getCreateBy()).isEqualTo("creator");
        assertThat(traffic.getModifyTime()).isEqualTo(modified);
        assertThat(traffic.getModifyBy()).isEqualTo("editor");
        assertThat(canary.getModifyTime()).isEqualTo(modified);
        assertThat(canary.getCreateTime()).isEqualTo(created);
    }

}
