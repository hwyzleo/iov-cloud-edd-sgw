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
 * V10 迁移契约静态校验（EDD-SGW-DSN-CR-010 售后服务网点移动路由登记）。
 * <p>
 * 不依赖数据库：直接解析 {@code V10__sgw_mobile_service_network_route.sql}，保证：
 * <ul>
 *     <li>V10 仅 1 条幂等路由 INSERT，无策略 INSERT、无 DDL/UPDATE/DELETE；</li>
 *     <li>路由 {@code mobile-service-network-v1} 的字段逐一对齐 DSN-CR-010 §17.2 精确契约；</li>
 *     <li>复用既有策略 {@code sgw-mobile-user}，全量种子为 8 策略 / 30 路由（含 V11）且引用闭合；</li>
 *     <li>售后服务网点前缀已同步到 {@link SgwAppPathCatalog}，list 与详情路径均命中唯一路由。</li>
 * </ul>
 * 真实 MySQL V1..V10 迁移、V10 重放幂等、草稿不自动发布与回滚置 enabled=0/row_valid=0
 * 由 {@code SgwRouteMigrationIT} / {@code SgwFoundationIT} 覆盖。
 *
 * @author hwyz_leo
 */
class SgwV10MigrationContractTest {

    private static final String EXACT_MATCH_JSON =
            "{\"paths\":[\"/api/mobile/service-network/**\"],\"methods\":[],\"hosts\":[],\"headers\":[],"
                    + "\"queryParams\":[],\"clientTypes\":[]}";

    @Test
    @DisplayName("V10 只写数据：仅 1 条幂等路由 INSERT，无策略 INSERT / DDL / UPDATE / DELETE")
    void v10IsSingleIdempotentRouteInsertWithoutPolicyOrDdl() {
        List<String> statements = statements();
        assertThat(statements).hasSize(1);
        String statement = statements.get(0);
        assertThat(upper(statement)).startsWith("INSERT INTO SGW_ROUTE (");
        assertThat(statement).contains("FROM DUAL");
        assertThat(statement).contains(
                "WHERE NOT EXISTS (SELECT 1 FROM sgw_route WHERE route_code = 'mobile-service-network-v1')");
        assertThat(upper(statement)).doesNotContain("ON DUPLICATE").doesNotContain("REPLACE INTO");
        assertThat(SeedSql.loadV10()).doesNotContain("INSERT INTO sgw_auth_policy");

        String body = stripComments(SeedSql.loadV10()).toUpperCase(Locale.ROOT);
        assertThat(body).doesNotContain("CREATE ").doesNotContain("ALTER ").doesNotContain("DROP ")
                .doesNotContain("TRUNCATE ").doesNotContain("DELETE ").doesNotContain("UPDATE ");
    }

    @Test
    @DisplayName("V10 精确契约：mobile-service-network-v1 → SERVICE/afs-asc，priority 273，MOBILE，复用 sgw-mobile-user")
    void v10RouteMatchesExactContract() {
        List<SeedSql.SeedRoute> routes = SeedSql.routesV10();
        assertThat(routes).hasSize(1);
        SeedSql.SeedRoute route = routes.get(0);
        assertThat(route.routeCode()).isEqualTo("mobile-service-network-v1");
        assertThat(route.paths()).containsExactly("/api/mobile/service-network/**");
        assertThat(route.targetService()).isEqualTo("afs-asc");
        assertThat(route.authPolicyCode()).isEqualTo("sgw-mobile-user");

        String sql = SeedSql.loadV10();
        String normalized = sql.replaceAll("\\s+", " ");
        assertThat(normalized).contains("'mobile-service-network-v1', '手机售后服务网点',");
        assertThat(normalized).contains(
                "'EDD-SGW-DSN-CR-010：/api/mobile/service-network/** → afs-asc；复用 sgw-mobile-user（AUTHENTICATED + MOBILE）'");
        assertThat(normalized).contains("273, 1,");
        assertThat(normalized).contains("'" + EXACT_MATCH_JSON + "'");
        assertThat(normalized).contains("'SERVICE', 'afs-asc', 'MOBILE'");
        assertThat(normalized).contains("NULL, 'sgw-mobile-user', NULL, NULL, 1, 1, 'flyway'");
        assertThat(normalized).doesNotContain("lb://").doesNotContain("'INTERNAL'");
        assertThat(normalized).doesNotContain("sgw-mobile-optional");
    }

    @Test
    @DisplayName("V10 复用既有策略：不自增策略，全量种子 8 策略 / 30 路由且引用闭合")
    void v10ReusesExistingPolicyAndSeedClosure() {
        assertThat(SeedSql.allPolicies()).hasSize(8);
        assertThat(SeedSql.allRoutes()).hasSize(30);
        assertThat(SeedSql.routesV10().stream().map(SeedSql.SeedRoute::routeCode).toList())
                .containsExactly("mobile-service-network-v1");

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
    @DisplayName("V10 与 App 路径清单同源：售后服务网点前缀已登记、AUTHENTICATED、目标 afs-asc、无 FORCED 豁免")
    void catalogCoversServiceNetworkPrefix() {
        SgwAppPathCatalog.AppPrefix prefix = SgwAppPathCatalog.APP_IN_USE_PREFIXES.stream()
                .filter(item -> item.prefix().equals("/api/mobile/service-network/**"))
                .findFirst()
                .orElseThrow(() -> new AssertionError("App 路径清单缺少售后服务网点前缀"));
        assertThat(prefix.routeCode()).isEqualTo("mobile-service-network-v1");
        assertThat(prefix.accessMode()).isEqualTo(AccessMode.AUTHENTICATED);
        assertThat(prefix.targetService()).isEqualTo("afs-asc");
        assertThat(prefix.vehicleControl()).isFalse();
        assertThat(SgwAppPathCatalog.FORCED_PREFIXES).doesNotContain("/api/mobile/service-network/**");
        assertThat(SgwAppPathCatalog.optionalAllowed("/api/mobile/service-network/**"))
                .as("售后服务网点路由为 AUTHENTICATED，OPTIONAL 禁用清单不变")
                .isTrue();
        assertThat(SeedSql.allRoutes()).anySatisfy(route -> {
            assertThat(route.routeCode()).isEqualTo(prefix.routeCode());
            assertThat(route.targetService()).isEqualTo(prefix.targetService());
            assertThat(route.authPolicyCode()).isEqualTo("sgw-mobile-user");
        });
    }

    @Test
    @DisplayName("路由命中：/api/mobile/service-network/v1/list 与 /{dealershipCode} 均命中唯一路由 mobile-service-network-v1")
    void routesMatchServiceNetworkPathsUniquely() {
        List<CompiledRoute> seeded = seedRoutes();
        for (String path : List.of(
                "/api/mobile/service-network",
                "/api/mobile/service-network/v1/list",
                "/api/mobile/service-network/v1/SHAS01")) {
            assertThat(matches(seeded, path))
                    .as("路径 %s 必须命中唯一售后服务网点路由", path)
                    .containsExactly("mobile-service-network-v1");
        }
        assertThat(matches(seeded, "/api/mobile/service-networkx/v1/list")).isEmpty();
        assertThat(matches(seeded, "/api/mobile/service/v1/pages/current"))
                .containsExactly("mobile-service-v1");
        assertThat(matches(seeded, "/api/mobile/other/service-network/v1/list")).isEmpty();
    }

    private List<String> statements() {
        List<String> statements = new ArrayList<>();
        StringBuilder current = new StringBuilder();
        for (String line : stripComments(SeedSql.loadV10()).split("\n")) {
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
