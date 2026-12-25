package net.hwyz.iov.cloud.edd.sgw.domain;

import net.hwyz.iov.cloud.edd.sgw.api.enums.AccessMode;
import net.hwyz.iov.cloud.edd.sgw.domain.catalog.SgwAppPathCatalog;
import net.hwyz.iov.cloud.edd.sgw.support.SeedSql;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * V7 迁移契约静态校验（EDD-SGW-DSN-CR-007 服务页移动路由登记）。
 * <p>
 * 不依赖数据库：直接解析 {@code V7__sgw_mobile_service_route.sql}，保证：
 * <ul>
 *     <li>服务页路由 {@code /api/mobile/service/v1/**} 指向 {@code SERVICE / mkt-cms}；</li>
 *     <li>认证策略为 {@code OPTIONAL} + {@code MOBILE} + 仅 {@code TOKEN}，不声明 scope 与权限点；</li>
 *     <li>路由策略引用闭合、插入幂等且无 DDL/DELETE/UPDATE；</li>
 *     <li>路径前缀已同步到 {@link SgwAppPathCatalog} 且允许 OPTIONAL。</li>
 * </ul>
 *
 * @author hwyz_leo
 */
class SgwV7MigrationContractTest {

    @Test
    @DisplayName("V7 只写数据：2 条幂等 INSERT，无 DDL/UPDATE/DELETE")
    void v7IsDataOnlyAndIdempotent() {
        List<String> statements = statements();
        assertThat(statements).hasSize(2);
        assertThat(statements).allSatisfy(statement -> {
            assertThat(upper(statement)).startsWith("INSERT INTO SGW_");
            assertThat(statement).contains("FROM DUAL");
            assertThat(statement).contains("WHERE NOT EXISTS (SELECT 1 FROM sgw_");
            assertThat(upper(statement)).doesNotContain("ON DUPLICATE")
                    .doesNotContain("REPLACE INTO");
        });
        String body = stripComments(SeedSql.loadV7()).toUpperCase(Locale.ROOT);
        assertThat(body).doesNotContain("CREATE ").doesNotContain("ALTER ").doesNotContain("DROP ")
                .doesNotContain("TRUNCATE ").doesNotContain("DELETE ").doesNotContain("UPDATE ");
    }

    @Test
    @DisplayName("V7 策略：OPTIONAL + MOBILE + 仅 TOKEN，不声明 scope/权限点")
    void v7PolicyIsOptionalTokenOnly() {
        List<SeedSql.SeedPolicy> policies = SeedSql.policiesV7();
        assertThat(policies).hasSize(1);
        SeedSql.SeedPolicy policy = policies.get(0);
        assertThat(policy.policyCode()).isEqualTo("sgw-mobile-optional");
        assertThat(policy.accessMode()).isEqualTo(AccessMode.OPTIONAL.name());
        assertThat(policy.allowedClientTypes()).isEqualTo("MOBILE");
        assertThat(policy.requiredScopes()).isNull();
        assertThat(policy.requiredPermissions()).isNull();

        String normalized = SeedSql.loadV7().replaceAll("\\s+", " ");
        assertThat(normalized).contains("credential_requirement");
        assertThat(normalized).contains("'OPTIONAL', 'TOKEN', 'MOBILE', NULL, NULL");
        assertThat(normalized).doesNotContain("'SIGNATURE'").doesNotContain("'TOKEN_AND_SIGNATURE'");
    }

    @Test
    @DisplayName("V7 路由：/api/mobile/service/v1/** → SERVICE / mkt-cms，引用 OPTIONAL 策略")
    void v7RouteTargetsMktCms() {
        List<SeedSql.SeedRoute> routes = SeedSql.routesV7();
        assertThat(routes).hasSize(1);
        SeedSql.SeedRoute route = routes.get(0);
        assertThat(route.routeCode()).isEqualTo("mobile-service-v1");
        assertThat(route.paths()).containsExactly("/api/mobile/service/v1/**");
        assertThat(route.targetService()).isEqualTo("mkt-cms");
        assertThat(route.authPolicyCode()).isEqualTo("sgw-mobile-optional");

        String sql = SeedSql.loadV7();
        assertThat(sql).contains("{\"paths\":[\"/api/mobile/service/v1/**\"]");
        assertThat(sql).contains("'SERVICE', 'mkt-cms', 'MOBILE'");
        assertThat(sql).doesNotContain("lb://").doesNotContain("'INTERNAL'");
    }

    @Test
    @DisplayName("V7 与 App 路径清单同源：服务页前缀已登记、允许 OPTIONAL 且目标一致")
    void catalogCoversServicePagePrefix() {
        SgwAppPathCatalog.AppPrefix prefix = SgwAppPathCatalog.APP_IN_USE_PREFIXES.stream()
                .filter(item -> item.prefix().equals("/api/mobile/service/v1/**"))
                .findFirst()
                .orElseThrow(() -> new AssertionError("App 路径清单缺少服务页前缀"));
        assertThat(prefix.routeCode()).isEqualTo("mobile-service-v1");
        assertThat(prefix.accessMode()).isEqualTo(AccessMode.OPTIONAL);
        assertThat(prefix.targetService()).isEqualTo("mkt-cms");
        assertThat(prefix.vehicleControl()).isFalse();
        assertThat(SgwAppPathCatalog.optionalAllowed("/api/mobile/service/v1/**")).isTrue();
        assertThat(SgwAppPathCatalog.FORCED_PREFIXES).contains("/api/mobile/service/v1/**");
        assertThat(SeedSql.allRoutes()).anySatisfy(route -> {
            assertThat(route.routeCode()).isEqualTo(prefix.routeCode());
            assertThat(route.targetService()).isEqualTo(prefix.targetService());
            assertThat(route.authPolicyCode()).isEqualTo("sgw-mobile-optional");
        });
        SeedSql.SeedPolicy policy = SeedSql.allPolicies().stream()
                .filter(item -> item.policyCode().equals("sgw-mobile-optional"))
                .findFirst().orElseThrow();
        assertThat(policy.accessMode()).isEqualTo(prefix.accessMode().name());
    }

    private List<String> statements() {
        List<String> statements = new ArrayList<>();
        StringBuilder current = new StringBuilder();
        for (String line : stripComments(SeedSql.loadV7()).split("\n")) {
            if (line.isBlank()) {
                continue;
            }
            current.append(line).append('\n');
            if (line.trim().endsWith(";")) {
                statements.add(current.toString().trim());
                current.setLength(0);
            }
        }
        if (!current.toString().isBlank()) {
            statements.add(current.toString().trim());
        }
        return statements;
    }

    private String stripComments(String sql) {
        StringBuilder result = new StringBuilder();
        for (String line : sql.split("\n")) {
            int marker = line.indexOf("--");
            result.append(marker >= 0 ? line.substring(0, marker) : line).append('\n');
        }
        return result.toString();
    }

    private String upper(String statement) {
        return statement.trim().toUpperCase(Locale.ROOT);
    }

}
