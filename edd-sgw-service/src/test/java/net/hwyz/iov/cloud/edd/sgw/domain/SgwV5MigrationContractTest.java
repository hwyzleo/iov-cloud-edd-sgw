package net.hwyz.iov.cloud.edd.sgw.domain;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * V5 迁移契约静态校验（EDD-SGW-DSN-CR-005）。
 * <p>
 * 不依赖数据库，保证：新增列为单值枚举、默认 TOKEN、无数据改写，且不触碰既有迁移。
 *
 * @author hwyz_leo
 */
class SgwV5MigrationContractTest {

    private static final String RESOURCE = "db/migration/V5__sgw_app_signature.sql";

    @Test
    @DisplayName("V5 仅新增 credential_requirement 列，默认 TOKEN 且与 access_mode 相邻")
    void v5AddsCredentialRequirementColumn() throws IOException {
        String sql = read();
        String normalized = body(sql).replaceAll("\\s+", " ");

        assertThat(normalized).contains("ALTER TABLE `sgw_auth_policy`");
        assertThat(normalized).contains("ADD COLUMN `credential_requirement` VARCHAR(32) NOT NULL DEFAULT 'TOKEN'");
        assertThat(normalized).contains("AFTER `access_mode`");
        assertThat(normalized).doesNotContainIgnoringCase("DROP COLUMN");
    }

    @Test
    @DisplayName("V5 不改写存量数据、不做多表变更")
    void v5DoesNotRewriteData() throws IOException {
        String executable = body(read());
        assertThat(executable).doesNotContainIgnoringCase("UPDATE ");
        assertThat(executable).doesNotContainIgnoringCase("INSERT ");
        assertThat(executable).doesNotContainIgnoringCase("DELETE ");
        assertThat(executable).doesNotContainIgnoringCase("CREATE TABLE");
        assertThat(executable).doesNotContainIgnoringCase("DROP TABLE");
        assertThat(executable).doesNotContainIgnoringCase("TRUNCATE");
    }

    private String body(String sql) {
        return sql.replaceAll("(?m)^\\s*--.*$", "");
    }

    private String read() throws IOException {
        try (InputStream stream = SgwV5MigrationContractTest.class.getClassLoader()
                .getResourceAsStream(RESOURCE)) {
            if (stream == null) {
                throw new IllegalStateException("未找到迁移脚本: " + RESOURCE);
            }
            return new String(stream.readAllBytes(), StandardCharsets.UTF_8);
        }
    }

}
