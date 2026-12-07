package net.hwyz.iov.cloud.edd.sgw.domain;

import net.hwyz.iov.cloud.edd.sgw.common.Json;
import net.hwyz.iov.cloud.edd.sgw.domain.model.AuthPolicy;
import net.hwyz.iov.cloud.edd.sgw.domain.model.CanaryPolicy;
import net.hwyz.iov.cloud.edd.sgw.domain.model.TrafficPolicy;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Instant;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * 策略审计字段与配置快照隔离测试。
 * <p>
 * 创建/修改人与时间只用于管理端列表展示，必须通过 {@code @JsonIgnore} 排除在不可变配置快照之外，
 * 避免升级后快照校验和变化或字段级 diff 出现审计噪声。
 *
 * @author hwyz_leo
 */
class PolicyAuditSnapshotIsolationTest {

    @Test
    @DisplayName("三类策略的审计字段不进入配置快照 JSON")
    void auditFieldsExcludedFromSnapshot() {
        Instant now = Instant.parse("2026-12-07T00:00:00Z");

        String auth = Json.write(AuthPolicy.builder().policyCode("a").createBy("u").createTime(now)
                .modifyBy("v").modifyTime(now).build());
        String traffic = Json.write(TrafficPolicy.builder().policyCode("t").createBy("u").createTime(now)
                .modifyBy("v").modifyTime(now).build());
        String canary = Json.write(CanaryPolicy.builder().policyCode("c").createBy("u").createTime(now)
                .modifyBy("v").modifyTime(now).build());

        for (String json : new String[]{auth, traffic, canary}) {
            assertThat(json).doesNotContain("createBy", "createTime", "modifyBy", "modifyTime");
        }
    }

}
