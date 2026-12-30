package net.hwyz.iov.cloud.edd.sgw.domain;

import net.hwyz.iov.cloud.edd.sgw.api.enums.AccessMode;
import net.hwyz.iov.cloud.edd.sgw.domain.catalog.SgwAppPathCatalog;
import net.hwyz.iov.cloud.edd.sgw.domain.model.RouteDefinition;
import net.hwyz.iov.cloud.edd.sgw.domain.model.RouteMatch;
import net.hwyz.iov.cloud.edd.sgw.domain.model.SgwConfiguration;
import net.hwyz.iov.cloud.edd.sgw.infrastructure.gateway.CompiledRoute;
import net.hwyz.iov.cloud.edd.sgw.infrastructure.gateway.CompiledSnapshot;
import net.hwyz.iov.cloud.edd.sgw.infrastructure.gateway.RouteMatcher;
import net.hwyz.iov.cloud.edd.sgw.infrastructure.gateway.SnapshotCompiler;
import net.hwyz.iov.cloud.edd.sgw.support.SeedSql;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.mock.http.server.reactive.MockServerHttpRequest;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * V9 迁移契约静态校验（EDD-SGW-DSN-CR-009 意见反馈移动路由登记）。
 * <p>
 * 不依赖数据库：直接解析 {@code V9__sgw_mobile_crm_feedback_route.sql}，保证：
 * <ul>
 *     <li>V9 仅 1 条幂等路由 INSERT，无策略 INSERT、无 DDL/UPDATE/DELETE；</li>
 *     <li>路由 {@code mobile-crm-feedback-v1} 的字段逐一对齐 DSN-CR-009 §2 精确契约；</li>
 *     <li>复用既有策略 {@code sgw-mobile-user}，全量种子为 8 策略 / 30 路由（含 V10/V11）且引用闭合；</li>
 *     <li>反馈前缀已同步到 {@link SgwAppPathCatalog}，零段与子路径均命中唯一路由。</li>
 * </ul>
 * 真实 MySQL V1..V9 迁移、V9 重放幂等、草稿不自动发布与回滚置 enabled=0/row_valid=0
 * 由 {@code SgwRouteMigrationIT} / {@code SgwFoundationIT} 覆盖。
 *
 * @author hwyz_leo
 */
class SgwV9MigrationContractTest {

    private static final String EXACT_MATCH_JSON =
            "{\"paths\":[\"/api/mobile/crm/v1/feedback/**\"],\"methods\":[],\"hosts\":[],\"headers\":[],"
                    + "\"queryParams\":[],\"clientTypes\":[]}";

    @Test
    @DisplayName("V9 只写数据：仅 1 条幂等路由 INSERT，无策略 INSERT / DDL / UPDATE / DELETE")
    void v9IsSingleIdempotentRouteInsertWithoutPolicyOrDdl() {
        List<String> statements = statements();
        assertThat(statements).hasSize(1);
        String statement = statements.get(0);
        assertThat(upper(statement)).startsWith("INSERT INTO SGW_ROUTE (");
        assertThat(statement).contains("FROM DUAL");
        assertThat(statement).contains(
                "WHERE NOT EXISTS (SELECT 1 FROM sgw_route WHERE route_code = 'mobile-crm-feedback-v1')");
        assertThat(upper(statement)).doesNotContain("ON DUPLICATE").doesNotContain("REPLACE INTO");
        assertThat(SeedSql.loadV9()).doesNotContain("INSERT INTO sgw_auth_policy");

        String body = stripComments(SeedSql.loadV9()).toUpperCase(Locale.ROOT);
        assertThat(body).doesNotContain("CREATE ").doesNotContain("ALTER ").doesNotContain("DROP ")
                .doesNotContain("TRUNCATE ").doesNotContain("DELETE ").doesNotContain("UPDATE ");
    }

    @Test
    @DisplayName("V9 精确契约：mobile-crm-feedback-v1 → SERVICE/mkt-crm，priority 272，MOBILE，复用 sgw-mobile-user")
    void v9RouteMatchesExactContract() {
        List<SeedSql.SeedRoute> routes = SeedSql.routesV9();
        assertThat(routes).hasSize(1);
        SeedSql.SeedRoute route = routes.get(0);
        assertThat(route.routeCode()).isEqualTo("mobile-crm-feedback-v1");
        assertThat(route.paths()).containsExactly("/api/mobile/crm/v1/feedback/**");
        assertThat(route.targetService()).isEqualTo("mkt-crm");
        assertThat(route.authPolicyCode()).isEqualTo("sgw-mobile-user");

        String sql = SeedSql.loadV9();
        String normalized = sql.replaceAll("\\s+", " ");
        assertThat(normalized).contains("'mobile-crm-feedback-v1', '手机意见反馈',");
        assertThat(normalized).contains(
                "'EDD-SGW-DSN-CR-009：/api/mobile/crm/v1/feedback/** → mkt-crm；复用 sgw-mobile-user（AUTHENTICATED + MOBILE）'");
        assertThat(normalized).contains("272, 1,");
        assertThat(normalized).contains("'" + EXACT_MATCH_JSON + "'");
        assertThat(normalized).contains("'SERVICE', 'mkt-crm', 'MOBILE'");
        assertThat(normalized).contains("NULL, 'sgw-mobile-user', NULL, NULL, 1, 1, 'flyway'");
        assertThat(normalized).doesNotContain("lb://").doesNotContain("'INTERNAL'");
        assertThat(normalized).doesNotContain("sgw-mobile-optional");
    }

    @Test
    @DisplayName("V9 复用既有策略：不自增策略，全量种子 8 策略 / 30 路由且引用闭合")
    void v9ReusesExistingPolicyAndSeedClosure() {
        assertThat(SeedSql.allPolicies()).hasSize(8);
        assertThat(SeedSql.allRoutes()).hasSize(30);
        assertThat(SeedSql.routesV9().stream().map(SeedSql.SeedRoute::routeCode).toList())
                .containsExactly("mobile-crm-feedback-v1");

        SeedSql.SeedPolicy policy = SeedSql.allPolicies().stream()
                .filter(item -> item.policyCode().equals("sgw-mobile-user"))
                .findFirst()
                .orElseThrow(() -> new AssertionError("缺少既有策略 sgw-mobile-user"));
        assertThat(policy.accessMode()).isEqualTo(AccessMode.AUTHENTICATED.name());
        assertThat(policy.allowedClientTypes()).isEqualTo("MOBILE");

        assertThat(SeedSql.allRoutes()).allSatisfy(route -> assertThat(SeedSql.allPolicies())
                .extracting(SeedSql.SeedPolicy::policyCode)
                .as("路由 %s 引用的策略 %s 必须存在", route.routeCode(), route.authPolicyCode())
                .contains(route.authPolicyCode()));
        assertThat(SeedSql.allPolicies()).allSatisfy(item -> assertThat(SeedSql.allRoutes())
                .extracting(SeedSql.SeedRoute::authPolicyCode)
                .as("策略 %s 必须被至少一条路由引用", item.policyCode())
                .contains(item.policyCode()));
    }

    @Test
    @DisplayName("V9 与 App 路径清单同源：反馈前缀已登记、AUTHENTICATED、目标 mkt-crm、FORCED")
    void catalogCoversFeedbackPrefix() {
        SgwAppPathCatalog.AppPrefix prefix = SgwAppPathCatalog.APP_IN_USE_PREFIXES.stream()
                .filter(item -> item.prefix().equals("/api/mobile/crm/v1/feedback/**"))
                .findFirst()
                .orElseThrow(() -> new AssertionError("App 路径清单缺少反馈前缀"));
        assertThat(prefix.routeCode()).isEqualTo("mobile-crm-feedback-v1");
        assertThat(prefix.accessMode()).isEqualTo(AccessMode.AUTHENTICATED);
        assertThat(prefix.targetService()).isEqualTo("mkt-crm");
        assertThat(prefix.vehicleControl()).isFalse();
        assertThat(SgwAppPathCatalog.FORCED_PREFIXES).contains("/api/mobile/crm/v1/feedback/**");
        assertThat(SgwAppPathCatalog.optionalAllowed("/api/mobile/crm/v1/feedback/**"))
                .as("反馈路由为 AUTHENTICATED 但并非车控/敏感前缀，OPTIONAL 禁用清单不变")
                .isTrue();
        assertThat(SeedSql.allRoutes()).anySatisfy(route -> {
            assertThat(route.routeCode()).isEqualTo(prefix.routeCode());
            assertThat(route.targetService()).isEqualTo(prefix.targetService());
            assertThat(route.authPolicyCode()).isEqualTo("sgw-mobile-user");
        });
    }

    @Test
    @DisplayName("路由命中：零段与 images/uploads、complete、{feedbackNo} 等均命中唯一路由 mobile-crm-feedback-v1")
    void routesMatchFeedbackPathsUniquely() {
        List<CompiledRoute> seeded = seedRoutes();
        for (String path : List.of(
                "/api/mobile/crm/v1/feedback",
                "/api/mobile/crm/v1/feedback/images/uploads",
                "/api/mobile/crm/v1/feedback/images/uploads/obj-001/complete",
                "/api/mobile/crm/v1/feedback/images/obj-001",
                "/api/mobile/crm/v1/feedback/FB202612290001")) {
            assertThat(matches(seeded, path))
                    .as("路径 %s 必须命中唯一反馈路由", path)
                    .containsExactly("mobile-crm-feedback-v1");
        }
        assertThat(matches(seeded, "/api/mobile/crm/v1/feedbackx/images/uploads")).isEmpty();
        assertThat(matches(seeded, "/api/mobile/crm/v1/test-drive")).isEmpty();
        assertThat(matches(seeded, "/api/mobile/other/feedback")).isEmpty();
    }

    private List<String> statements() {
        List<String> statements = new ArrayList<>();
        StringBuilder current = new StringBuilder();
        for (String line : stripComments(SeedSql.loadV9()).split("\n")) {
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

    private List<CompiledRoute> seedRoutes() {
        SgwConfiguration configuration = SgwConfiguration.builder()
                .routes(SeedSql.allRoutes().stream()
                        .map(seed -> RouteDefinition.builder()
                                .routeCode(seed.routeCode())
                                .routeName(seed.routeCode())
                                .priority(100)
                                .enabled(true)
                                .match(RouteMatch.builder().paths(seed.paths()).build())
                                .authPolicyCode(seed.authPolicyCode())
                                .build())
                        .toList())
                .build();
        return new SnapshotCompiler().compile(1L, "seed", configuration).getRoutes();
    }

    private List<String> matches(List<CompiledRoute> routes, String path) {
        RouteMatcher matcher = new RouteMatcher();
        CompiledSnapshot snapshot = new CompiledSnapshot(
                1L, "seed", SgwConfiguration.builder().build(), routes, Instant.now());
        Optional<CompiledRoute> matched = matcher.match(snapshot, MockServerHttpRequest.get(path).build());
        return matched.map(route -> List.of(route.routeCode())).orElseGet(List::of);
    }

}
