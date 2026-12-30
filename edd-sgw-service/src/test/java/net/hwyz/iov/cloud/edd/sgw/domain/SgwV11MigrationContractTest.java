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
 * V11 迁移契约静态校验（EDD-SGW-DSN-CR-011 App 版本管理匿名检查路由登记）。
 * <p>
 * 不依赖数据库：直接解析 {@code V11__sgw_mobile_app_version_route.sql}，保证：
 * <ul>
 *     <li>V11 仅 1 条幂等路由 INSERT，无策略 INSERT、无 DDL/UPDATE/DELETE；</li>
 *     <li>路由 {@code mobile-app-version-v1} 的字段逐一对齐 DSN-CR-011 §18.2 精确契约；</li>
 *     <li>复用既有 ANONYMOUS 策略 {@code sgw-anon-mobile-content}，全量种子为 8 策略 / 30 路由且引用闭合；</li>
 *     <li>App 版本检查前缀已同步到 {@link SgwAppPathCatalog}，目标 mkt-cms、无 FORCED 豁免、
 *         /check 及子路径命中唯一路由且管理面 /api/mpt/** 不在 SGW 路由与目录。</li>
 * </ul>
 * 真实 MySQL V1..V11 迁移、V11 重放幂等、草稿不自动发布与回滚置 enabled=0/row_valid=0
 * 由 {@code SgwRouteMigrationIT} / {@code SgwFoundationIT} 覆盖。
 *
 * @author hwyz_leo
 */
class SgwV11MigrationContractTest {

    private static final String EXACT_MATCH_JSON =
            "{\"paths\":[\"/api/mobile/app/version/v1/**\"],\"methods\":[],\"hosts\":[],\"headers\":[],"
                    + "\"queryParams\":[],\"clientTypes\":[]}";

    @Test
    @DisplayName("V11 只写数据：仅 1 条幂等路由 INSERT，无策略 INSERT / DDL / UPDATE / DELETE")
    void v11IsSingleIdempotentRouteInsertWithoutPolicyOrDdl() {
        List<String> statements = statements();
        assertThat(statements).hasSize(1);
        String statement = statements.get(0);
        assertThat(upper(statement)).startsWith("INSERT INTO SGW_ROUTE (");
        assertThat(statement).contains("FROM DUAL");
        assertThat(statement).contains(
                "WHERE NOT EXISTS (SELECT 1 FROM sgw_route WHERE route_code = 'mobile-app-version-v1')");
        assertThat(upper(statement)).doesNotContain("ON DUPLICATE").doesNotContain("REPLACE INTO");
        assertThat(SeedSql.loadV11()).doesNotContain("INSERT INTO sgw_auth_policy");

        String body = stripComments(SeedSql.loadV11()).toUpperCase(Locale.ROOT);
        assertThat(body).doesNotContain("CREATE ").doesNotContain("ALTER ").doesNotContain("DROP ")
                .doesNotContain("TRUNCATE ").doesNotContain("DELETE ").doesNotContain("UPDATE ");
    }

    @Test
    @DisplayName("V11 精确契约：mobile-app-version-v1 → SERVICE/mkt-cms，priority 274，client_types NULL，复用 sgw-anon-mobile-content")
    void v11RouteMatchesExactContract() {
        List<SeedSql.SeedRoute> routes = SeedSql.routesV11();
        assertThat(routes).hasSize(1);
        SeedSql.SeedRoute route = routes.get(0);
        assertThat(route.routeCode()).isEqualTo("mobile-app-version-v1");
        assertThat(route.paths()).containsExactly("/api/mobile/app/version/v1/**");
        assertThat(route.targetService()).isEqualTo("mkt-cms");
        assertThat(route.authPolicyCode()).isEqualTo("sgw-anon-mobile-content");

        String sql = SeedSql.loadV11();
        String normalized = sql.replaceAll("\\s+", " ");
        assertThat(normalized).contains("'mobile-app-version-v1', '手机App版本检查',");
        assertThat(normalized).contains(
                "'EDD-SGW-DSN-CR-011：/api/mobile/app/version/v1/** → mkt-cms；匿名只读（复用 sgw-anon-mobile-content）'");
        assertThat(normalized).contains("274, 1,");
        assertThat(normalized).contains("'" + EXACT_MATCH_JSON + "'");
        assertThat(normalized).contains("'SERVICE', 'mkt-cms', NULL");
        assertThat(normalized).contains("NULL, 'sgw-anon-mobile-content', NULL, NULL, 1, 1, 'flyway'");
        assertThat(normalized).doesNotContain("lb://").doesNotContain("'INTERNAL'");
        assertThat(normalized).doesNotContain("sgw-mobile-optional").doesNotContain("sgw-mobile-user");
    }

    @Test
    @DisplayName("V11 复用既有 ANONYMOUS 策略：不自增策略，全量种子 8 策略 / 30 路由且引用闭合")
    void v11ReusesExistingPolicyAndSeedClosure() {
        assertThat(SeedSql.allPolicies()).hasSize(8);
        assertThat(SeedSql.allRoutes()).hasSize(30);
        assertThat(SeedSql.routesV11().stream().map(SeedSql.SeedRoute::routeCode).toList())
                .containsExactly("mobile-app-version-v1");

        SeedSql.SeedPolicy policy = SeedSql.allPolicies().stream()
                .filter(item -> item.policyCode().equals("sgw-anon-mobile-content"))
                .findFirst()
                .orElseThrow(() -> new AssertionError("缺少既有策略 sgw-anon-mobile-content"));
        assertThat(policy.accessMode()).isEqualTo(AccessMode.ANONYMOUS.name());
        assertThat(policy.allowedClientTypes()).isNull();
        assertThat(policy.requiredScopes()).isNull();
        assertThat(policy.requiredPermissions()).isNull();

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
    @DisplayName("V11 与 App 路径清单同源：版本检查前缀已登记、ANONYMOUS、目标 mkt-cms、无 FORCED 豁免、管理面不入目录")
    void catalogCoversAppVersionPrefix() {
        SgwAppPathCatalog.AppPrefix prefix = SgwAppPathCatalog.APP_IN_USE_PREFIXES.stream()
                .filter(item -> item.prefix().equals("/api/mobile/app/version/v1/**"))
                .findFirst()
                .orElseThrow(() -> new AssertionError("App 路径清单缺少 App 版本检查前缀"));
        assertThat(prefix.routeCode()).isEqualTo("mobile-app-version-v1");
        assertThat(prefix.accessMode()).isEqualTo(AccessMode.ANONYMOUS);
        assertThat(prefix.targetService()).isEqualTo("mkt-cms");
        assertThat(prefix.vehicleControl()).isFalse();
        assertThat(SgwAppPathCatalog.FORCED_PREFIXES)
                .as("iOS AppVersionAPI.swift 与 SGW 同批落地，不得保留 FORCED 临时豁免")
                .doesNotContain("/api/mobile/app/version/v1/**");
        assertThat(SgwAppPathCatalog.optionalAllowed("/api/mobile/app/version/v1/**"))
                .as("匿名版本检查前缀不受 OPTIONAL 禁用清单影响")
                .isTrue();
        assertThat(SeedSql.allRoutes()).anySatisfy(route -> {
            assertThat(route.routeCode()).isEqualTo(prefix.routeCode());
            assertThat(route.targetService()).isEqualTo(prefix.targetService());
            assertThat(route.authPolicyCode()).isEqualTo("sgw-anon-mobile-content");
        });

        assertThat(SeedSql.allRoutes().stream().flatMap(route -> route.paths().stream()))
                .as("管理面 /api/mpt/** 不得登记为 SGW 数据面路由")
                .noneMatch(path -> path.startsWith("/api/mpt"));
        assertThat(SgwAppPathCatalog.APP_IN_USE_PREFIXES)
                .extracting(SgwAppPathCatalog.AppPrefix::prefix)
                .as("管理面 /api/mpt/** 不得进入 App 路径目录")
                .noneMatch(prefixPath -> prefixPath.startsWith("/api/mpt"));
    }

    @Test
    @DisplayName("路由命中：/api/mobile/app/version/v1/check 及子路径命中唯一路由 mobile-app-version-v1，既有路由不串扰")
    void routesMatchAppVersionPathsUniquely() {
        List<CompiledRoute> seeded = seedRoutes();
        for (String path : List.of(
                "/api/mobile/app/version/v1",
                "/api/mobile/app/version/v1/check",
                "/api/mobile/app/version/v1/check/",
                "/api/mobile/app/version/v1/anything")) {
            assertThat(matches(seeded, path))
                    .as("路径 %s 必须命中唯一 App 版本检查路由", path)
                    .containsExactly("mobile-app-version-v1");
        }
        assertThat(matches(seeded, "/api/mobile/app/version/v1x")).isEmpty();
        assertThat(matches(seeded, "/api/mobile/app/version/v1x/check")).isEmpty();
        assertThat(matches(seeded, "/api/mobile/other/app/version/v1/check")).isEmpty();
        assertThat(matches(seeded, "/api/mobile/service/v1/pages/current"))
                .containsExactly("mobile-service-v1");
        assertThat(matches(seeded, "/api/mobile/explore/v1/channels"))
                .containsExactly("mobile-explore-v1");
    }

    private List<String> statements() {
        List<String> statements = new ArrayList<>();
        StringBuilder current = new StringBuilder();
        for (String line : stripComments(SeedSql.loadV11()).split("\n")) {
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
