package net.hwyz.iov.cloud.edd.sgw.it;

import net.hwyz.iov.cloud.edd.sgw.common.Json;
import net.hwyz.iov.cloud.edd.sgw.support.SeedSql;
import org.flywaydb.core.Flyway;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.MethodOrderer;
import org.junit.jupiter.api.Order;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInstance;
import org.junit.jupiter.api.TestMethodOrder;
import org.junit.jupiter.api.extension.ExtendWith;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * V3 + V4 真实库迁移集成测试（EDD-SGW-DSN-CR-003 终审修复 B-2 / B-3）。
 * <p>
 * 在本地 MySQL 上真实执行 {@code V1}–{@code V11} Flyway 迁移并断言：
 * <ul>
 *     <li>V3 基线 + V4 补登 + V6 业务域 + V7 服务页 + V8 能源路由 + V9 意见反馈路由 + V10 售后网点路由 + V11 App 版本检查路由全部落库（8 策略 / 30 路由）；</li>
 *     <li>V4/V6/V7/V8/V9/V10/V11 可幂等重跑（重复执行脚本不再产生任何新行）；</li>
 *     <li>车控路由在库中为 AUTHENTICATED + MOBILE + scope/权限点，显式断言不是 ANONYMOUS；</li>
 *     <li>存量空策略路由按路径前缀被回填，运营已显式配置的行不被覆盖；</li>
 *     <li>迁移只写草稿不自动发布；回滚可置 enabled=0 / row_valid=0 而不删除行。</li>
 * </ul>
 * 使用独立库 {@code db_sgw_v4_it}，与 {@code SgwFoundationIT}（{@code db_sgw_it}）隔离；
 * MySQL 不可用时由 {@link InfrastructureCondition} 跳过（与既有 IT 模式一致）。
 *
 * @author hwyz_leo
 */
@ExtendWith(InfrastructureCondition.class)
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
@TestMethodOrder(MethodOrderer.OrderAnnotation.class)
class SgwRouteMigrationIT {

    private static final String DATABASE = "db_sgw_v4_it";

    private static final String USERNAME = "root";

    private static final String PASSWORD = "9jpHx:G9NBM@Wst";

    private static final List<String> VEHICLE_CONTROL_ROUTES = List.of(
            "mobile-vehicle-unlock", "mobile-vehicle-lock", "mobile-vehicle-window",
            "mobile-vehicle-trunk", "mobile-rvc-v1");

    @BeforeAll
    void migrateFreshDatabase() throws SQLException {
        try (Connection connection = DriverManager.getConnection(serverUrl(), USERNAME, PASSWORD);
             Statement statement = connection.createStatement()) {
            statement.execute("DROP DATABASE IF EXISTS " + DATABASE);
            statement.execute("CREATE DATABASE " + DATABASE
                    + " DEFAULT CHARACTER SET utf8mb4 COLLATE utf8mb4_general_ci");
        }
        Flyway flyway = Flyway.configure()
                .dataSource(url(), USERNAME, PASSWORD)
                .locations("classpath:db/migration")
                .baselineOnMigrate(true)
                .baselineVersion("1")
                .validateOnMigrate(true)
                .load();
        assertThat(flyway.migrate().migrationsExecuted).as("V1..V11 应全部执行").isEqualTo(11);
    }

    @Test
    @Order(1)
    @DisplayName("B-2：V3 基线 + V4 补登的路由与策略全部落库（且无内部服务域前缀）")
    void seedsApplied() throws SQLException {
        assertThat(count("SELECT COUNT(*) FROM sgw_auth_policy")).as("V3 5 + V4 1 + V6 1 + V7 1 策略").isEqualTo(8);
        assertThat(count("SELECT COUNT(*) FROM sgw_route"))
                .as("V3 10 + V4 7 + V6 8 + V7 1 + V8 1 + V9 1 + V10 1 + V11 1 路由").isEqualTo(30);
        assertThat(count("SELECT COUNT(*) FROM sgw_config_version"))
                .as("迁移只写草稿，不得自动发布配置版本").isZero();
        assertThat(count("SELECT COUNT(*) FROM sgw_publication"))
                .as("迁移只写草稿，不得自动产生发布记录").isZero();
        assertThat(count("SELECT COUNT(*) FROM sgw_auth_policy WHERE access_mode = 'INTERNAL'"))
                .as("网关不存在内部服务域访问模式").isZero();
        assertThat(count("SELECT COUNT(*) FROM sgw_route WHERE JSON_SEARCH(match_json, 'one', '/api/service/%') "
                + "IS NOT NULL")).as("不得登记内部服务域路由（内部服务间不经网关）").isZero();
        assertThat(count("SELECT COUNT(*) FROM sgw_auth_policy WHERE policy_code = 'sgw-internal-service'"))
                .as("不得登记内部服务域策略").isZero();
        assertThat(count("SELECT COUNT(*) FROM sgw_route WHERE auth_policy_code IS NULL OR TRIM(auth_policy_code) = ''"))
                .as("种子路由不得存在空策略").isZero();
        assertThat(count("SELECT COUNT(*) FROM sgw_auth_policy WHERE access_mode = 'ANONYMOUS'"))
                .as("匿名策略仅限认证入口、开放平台与 App 公开内容").isEqualTo(4);
        assertThat(count("SELECT COUNT(*) FROM sgw_auth_policy WHERE access_mode = 'OPTIONAL'"))
                .as("V7 仅登记 1 条服务页 OPTIONAL 策略").isEqualTo(1);
        assertThat(count("SELECT COUNT(*) FROM sgw_route WHERE route_code = 'mobile-service-v1' "
                + "AND target_type = 'SERVICE' AND target_value = 'mkt-cms' "
                + "AND auth_policy_code = 'sgw-mobile-optional'"))
                .as("V7 服务页路由必须指向 SERVICE / mkt-cms 并绑定 OPTIONAL 策略").isEqualTo(1);
        assertThat(count("SELECT COUNT(*) FROM sgw_route WHERE route_code = 'mobile-energy-v1' "
                + "AND target_type = 'SERVICE' AND target_value = 'iov-es' "
                + "AND auth_policy_code = 'sgw-mobile-user'"))
                .as("V8 能源路由必须指向 SERVICE / iov-es 并复用 sgw-mobile-user").isEqualTo(1);
        assertThat(count("SELECT COUNT(*) FROM sgw_route WHERE route_code = 'mobile-crm-feedback-v1' "
                + "AND target_type = 'SERVICE' AND target_value = 'mkt-crm' "
                + "AND auth_policy_code = 'sgw-mobile-user' AND priority = 272"))
                .as("V9 意见反馈路由必须指向 SERVICE / mkt-crm 并复用 sgw-mobile-user（priority 272）")
                .isEqualTo(1);
        assertThat(count("SELECT COUNT(*) FROM sgw_route WHERE route_code = 'mobile-service-network-v1' "
                + "AND target_type = 'SERVICE' AND target_value = 'afs-asc' "
                + "AND auth_policy_code = 'sgw-mobile-user' AND priority = 273"))
                .as("V10 售后服务网点路由必须指向 SERVICE / afs-asc 并复用 sgw-mobile-user（priority 273）")
                .isEqualTo(1);
        assertThat(count("SELECT COUNT(*) FROM sgw_route WHERE route_code = 'mobile-app-version-v1' "
                + "AND target_type = 'SERVICE' AND target_value = 'mkt-cms' "
                + "AND auth_policy_code = 'sgw-anon-mobile-content' AND priority = 274 "
                + "AND client_types IS NULL"))
                .as("V11 App 版本检查路由必须指向 SERVICE / mkt-cms 并复用 sgw-anon-mobile-content（priority 274）")
                .isEqualTo(1);
        assertThat(count("SELECT COUNT(*) FROM sgw_route r JOIN sgw_auth_policy p ON p.policy_code = r.auth_policy_code "
                + "WHERE p.access_mode = 'ANONYMOUS' AND r.route_code LIKE 'mobile-vehicle-%'"))
                .as("车控路由不得命中匿名策略").isZero();
        for (String routeCode : VEHICLE_CONTROL_ROUTES) {
            assertThat(count("SELECT COUNT(*) FROM sgw_route WHERE route_code = '" + routeCode + "'"))
                    .as("车控路由 %s 必须存在", routeCode).isEqualTo(1);
        }
    }

    @Test
    @Order(2)
    @DisplayName("B-2：车控路由在库中为 AUTHENTICATED + MOBILE + scope/权限点（显式非 ANONYMOUS）")
    void vehicleControlRoutesAreAuthenticated() throws SQLException {
        for (String routeCode : VEHICLE_CONTROL_ROUTES) {
            Map<String, String> row = queryOne("SELECT p.access_mode, p.allowed_client_types, p.required_scopes, "
                    + "p.required_permissions FROM sgw_route r JOIN sgw_auth_policy p ON p.policy_code = r.auth_policy_code "
                    + "WHERE r.route_code = '" + routeCode + "'");
            assertThat(row).as("车控路由 %s 必须引用存在的策略", routeCode).isNotEmpty();
            assertThat(row.get("access_mode")).as("车控路由 %s 必须已认证", routeCode).isEqualTo("AUTHENTICATED");
            assertThat(row.get("access_mode")).as("车控路由 %s 严禁 ANONYMOUS", routeCode).isNotEqualTo("ANONYMOUS");
            assertThat(row.get("allowed_client_types")).as("车控路由 %s 必须允许 MOBILE", routeCode).contains("MOBILE");
            assertThat(row.get("required_scopes")).as("车控路由 %s 必须登记 scope", routeCode).isNotBlank();
            assertThat(row.get("required_permissions")).as("车控路由 %s 必须登记权限点", routeCode).isNotBlank();
        }
    }

    @Test
    @Order(3)
    @DisplayName("B-3：存量空策略路由按路径前缀回填，运营显式配置不被覆盖")
    void backfillOnlyFillsEmptyPolicies() throws SQLException {
        execute("INSERT INTO sgw_route (route_code, route_name, priority, enabled, match_json, target_type, "
                + "target_value, client_types, auth_policy_code, row_version, row_valid, create_by) VALUES "
                + "('legacy-unlock', '历史车控', 500, 1, '{\"paths\":[\"/unlockVehicle\"]}', 'SERVICE', "
                + "'rvc-service', NULL, NULL, 1, 1, 'operator')");
        execute("INSERT INTO sgw_route (route_code, route_name, priority, enabled, match_json, target_type, "
                + "target_value, client_types, auth_policy_code, row_version, row_valid, create_by) VALUES "
                + "('legacy-account', '历史账号', 501, 1, '{\"paths\":[\"/mp/account/info\"]}', 'SERVICE', "
                + "'tsp-account', 'MOBILE', '', 1, 1, 'operator')");
        execute("INSERT INTO sgw_route (route_code, route_name, priority, enabled, match_json, target_type, "
                + "target_value, client_types, auth_policy_code, row_version, row_valid, create_by) VALUES "
                + "('legacy-configured', '运营已配置', 502, 1, '{\"paths\":[\"/mp/rvc/cmd\"]}', 'SERVICE', "
                + "'rvc-service', NULL, 'sgw-anon-open-api', 1, 1, 'operator')");

        rerunV4();

        assertThat(text("SELECT auth_policy_code FROM sgw_route WHERE route_code = 'legacy-unlock'"))
                .as("历史车控路由必须回填到车控策略").isEqualTo("sgw-mobile-vehicle-control");
        assertThat(text("SELECT auth_policy_code FROM sgw_route WHERE route_code = 'legacy-account'"))
                .as("空串策略也必须视为未配置并回填").isEqualTo("sgw-mobile-user");
        assertThat(text("SELECT auth_policy_code FROM sgw_route WHERE route_code = 'legacy-configured'"))
                .as("运营已显式配置的行绝不能被覆盖").isEqualTo("sgw-anon-open-api");
        assertThat(text("SELECT client_types FROM sgw_route WHERE route_code = 'legacy-account'"))
                .as("运营已显式配置的 client_types 必须保留").isEqualTo("MOBILE");
        assertThat(text("SELECT modify_by FROM sgw_route WHERE route_code = 'legacy-unlock'"))
                .as("回填必须留痕，便于精确回滚").isEqualTo("flyway-v4-backfill");
        assertThat(count("SELECT COUNT(*) FROM sgw_route WHERE auth_policy_code IS NULL OR TRIM(auth_policy_code) = ''"))
                .as("回填后不得存在空策略路由").isZero();
    }

    @Test
    @Order(4)
    @DisplayName("B-3：V4 可幂等重跑（重复执行不产生新行、不改变回填结果）")
    void v4IsIdempotentOnRerun() throws SQLException {
        long policies = count("SELECT COUNT(*) FROM sgw_auth_policy");
        long routes = count("SELECT COUNT(*) FROM sgw_route");
        String fingerprint = fingerprint();

        rerunV4();

        assertThat(count("SELECT COUNT(*) FROM sgw_auth_policy")).isEqualTo(policies);
        assertThat(count("SELECT COUNT(*) FROM sgw_route")).isEqualTo(routes);
        assertThat(fingerprint()).as("回填结果必须稳定（重跑影响 0 行）").isEqualTo(fingerprint);
        assertThat(count("SELECT COUNT(*) FROM (SELECT policy_code FROM sgw_auth_policy "
                + "GROUP BY policy_code HAVING COUNT(*) > 1) t")).as("策略编码唯一").isZero();
        assertThat(count("SELECT COUNT(*) FROM (SELECT route_code FROM sgw_route "
                + "GROUP BY route_code HAVING COUNT(*) > 1) t")).as("路由编码唯一").isZero();
    }

    @Test
    @Order(5)
    @DisplayName("V6 可幂等重跑（重复执行不产生新行、不改变结果）")
    void v6IsIdempotentOnRerun() throws SQLException {
        long policies = count("SELECT COUNT(*) FROM sgw_auth_policy");
        long routes = count("SELECT COUNT(*) FROM sgw_route");

        rerunV6();

        assertThat(count("SELECT COUNT(*) FROM sgw_auth_policy")).isEqualTo(policies);
        assertThat(count("SELECT COUNT(*) FROM sgw_route")).isEqualTo(routes);
        assertThat(count("SELECT COUNT(*) FROM (SELECT policy_code FROM sgw_auth_policy "
                + "GROUP BY policy_code HAVING COUNT(*) > 1) t")).as("策略编码唯一").isZero();
        assertThat(count("SELECT COUNT(*) FROM (SELECT route_code FROM sgw_route "
                + "GROUP BY route_code HAVING COUNT(*) > 1) t")).as("路由编码唯一").isZero();
    }

    @Test
    @Order(6)
    @DisplayName("V7 服务页路由与 OPTIONAL 策略落库契约，且可幂等重跑")
    void v7ServiceRouteAndOptionalPolicyAreIdempotent() throws SQLException {
        Map<String, String> policy = queryOne("SELECT access_mode, credential_requirement, "
                + "allowed_client_types, required_scopes, required_permissions FROM sgw_auth_policy "
                + "WHERE policy_code = 'sgw-mobile-optional'");
        assertThat(policy).isNotEmpty();
        assertThat(policy.get("access_mode")).isEqualTo("OPTIONAL");
        assertThat(policy.get("credential_requirement")).isEqualTo("TOKEN");
        assertThat(policy.get("allowed_client_types")).isEqualTo("MOBILE");
        assertThat(policy.get("required_scopes")).isNull();
        assertThat(policy.get("required_permissions")).isNull();

        Map<String, String> route = queryOne("SELECT target_type, target_value, auth_policy_code, match_json "
                + "FROM sgw_route WHERE route_code = 'mobile-service-v1'");
        assertThat(route).isNotEmpty();
        assertThat(route.get("target_type")).isEqualTo("SERVICE");
        assertThat(route.get("target_value")).isEqualTo("mkt-cms");
        assertThat(route.get("auth_policy_code")).isEqualTo("sgw-mobile-optional");
        assertThat(route.get("match_json")).contains("/api/mobile/service/v1/**");

        long policies = count("SELECT COUNT(*) FROM sgw_auth_policy");
        long routes = count("SELECT COUNT(*) FROM sgw_route");
        rerunV7();
        assertThat(count("SELECT COUNT(*) FROM sgw_auth_policy")).isEqualTo(policies);
        assertThat(count("SELECT COUNT(*) FROM sgw_route")).isEqualTo(routes);
    }

    @Test
    @Order(7)
    @DisplayName("V8 能源路由精确契约落库，且可幂等重跑、不覆盖管理员修改")
    void v8EnergyRouteContractAndIdempotency() throws SQLException {
        Map<String, String> route = queryOne("SELECT route_name, description, priority, enabled, match_json, "
                + "target_type, target_value, client_types, transform_json, auth_policy_code, traffic_policy_code, "
                + "canary_policy_code, row_version, row_valid, create_by FROM sgw_route "
                + "WHERE route_code = 'mobile-energy-v1'");
        assertThat(route).isNotEmpty();
        assertThat(route.get("route_name")).isEqualTo("手机能源服务");
        assertThat(route.get("description")).contains("/api/mobile/energy/**").contains("iov-es")
                .contains("sgw-mobile-user");
        assertThat(route.get("priority")).isEqualTo("271");
        assertThat(route.get("enabled")).isEqualTo("1");
        assertThat(Json.tree(route.get("match_json")).get("paths").toString())
                .isEqualTo("[\"/api/mobile/energy/**\"]");
        for (String emptyField : List.of("methods", "hosts", "headers", "queryParams", "clientTypes")) {
            assertThat(Json.tree(route.get("match_json")).get(emptyField).size())
                    .as("match_json.%s 必须为空数组", emptyField).isZero();
        }
        assertThat(route.get("target_type")).isEqualTo("SERVICE");
        assertThat(route.get("target_value")).isEqualTo("iov-es");
        assertThat(route.get("client_types")).isEqualTo("MOBILE");
        assertThat(route.get("transform_json")).isNull();
        assertThat(route.get("auth_policy_code")).isEqualTo("sgw-mobile-user");
        assertThat(route.get("traffic_policy_code")).isNull();
        assertThat(route.get("canary_policy_code")).isNull();
        assertThat(route.get("row_version")).isEqualTo("1");
        assertThat(route.get("row_valid")).isEqualTo("1");
        assertThat(route.get("create_by")).isEqualTo("flyway");

        Map<String, String> policy = queryOne("SELECT access_mode, allowed_client_types "
                + "FROM sgw_auth_policy WHERE policy_code = 'sgw-mobile-user'");
        assertThat(policy).isNotEmpty();
        assertThat(policy.get("access_mode")).isEqualTo("AUTHENTICATED");
        assertThat(policy.get("allowed_client_types")).isEqualTo("MOBILE");

        long policies = count("SELECT COUNT(*) FROM sgw_auth_policy");
        long routes = count("SELECT COUNT(*) FROM sgw_route");
        rerunV8();
        assertThat(count("SELECT COUNT(*) FROM sgw_auth_policy")).as("V8 不新增策略，重跑不得多行")
                .isEqualTo(policies).isEqualTo(8);
        assertThat(count("SELECT COUNT(*) FROM sgw_route")).as("V8 重跑不得产生重复行")
                .isEqualTo(routes);
        assertThat(count("SELECT COUNT(*) FROM (SELECT route_code FROM sgw_route "
                + "GROUP BY route_code HAVING COUNT(*) > 1) t")).as("路由编码唯一").isZero();
    }

    @Test
    @Order(8)
    @DisplayName("V8 回滚口径：后续迁移置 enabled=0 / row_valid=0，禁止 DELETE")
    void v8RollbackDisablesWithoutDelete() throws SQLException {
        long routesBefore = count("SELECT COUNT(*) FROM sgw_route");
        execute("UPDATE sgw_route SET enabled = 0, row_valid = 0 WHERE route_code = 'mobile-energy-v1'");
        Map<String, String> route = queryOne("SELECT enabled, row_valid FROM sgw_route "
                + "WHERE route_code = 'mobile-energy-v1'");
        assertThat(route).isNotEmpty();
        assertThat(route.get("enabled")).isEqualTo("0");
        assertThat(route.get("row_valid")).isEqualTo("0");
        assertThat(count("SELECT COUNT(*) FROM sgw_route")).as("回滚禁止 DELETE，总行数不变")
                .isEqualTo(routesBefore).isEqualTo(33);
        assertThat(count("SELECT COUNT(*) FROM sgw_route WHERE row_valid = 1 AND enabled = 1"))
                .as("回滚后仅有效启用路由数减少 1").isEqualTo(routesBefore - 1);
    }

    @Test
    @Order(9)
    @DisplayName("V9 意见反馈路由精确契约落库，且可幂等重跑、不覆盖管理员修改")
    void v9FeedbackRouteContractAndIdempotency() throws SQLException {
        Map<String, String> route = queryOne("SELECT route_name, description, priority, enabled, match_json, "
                + "target_type, target_value, client_types, transform_json, auth_policy_code, traffic_policy_code, "
                + "canary_policy_code, row_version, row_valid, create_by FROM sgw_route "
                + "WHERE route_code = 'mobile-crm-feedback-v1'");
        assertThat(route).isNotEmpty();
        assertThat(route.get("route_name")).isEqualTo("手机意见反馈");
        assertThat(route.get("description")).contains("/api/mobile/crm/v1/feedback/**").contains("mkt-crm")
                .contains("sgw-mobile-user");
        assertThat(route.get("priority")).isEqualTo("272");
        assertThat(route.get("enabled")).isEqualTo("1");
        assertThat(Json.tree(route.get("match_json")).get("paths").toString())
                .isEqualTo("[\"/api/mobile/crm/v1/feedback/**\"]");
        for (String emptyField : List.of("methods", "hosts", "headers", "queryParams", "clientTypes")) {
            assertThat(Json.tree(route.get("match_json")).get(emptyField).size())
                    .as("match_json.%s 必须为空数组", emptyField).isZero();
        }
        assertThat(route.get("target_type")).isEqualTo("SERVICE");
        assertThat(route.get("target_value")).isEqualTo("mkt-crm");
        assertThat(route.get("client_types")).isEqualTo("MOBILE");
        assertThat(route.get("transform_json")).isNull();
        assertThat(route.get("auth_policy_code")).isEqualTo("sgw-mobile-user");
        assertThat(route.get("traffic_policy_code")).isNull();
        assertThat(route.get("canary_policy_code")).isNull();
        assertThat(route.get("row_version")).isEqualTo("1");
        assertThat(route.get("row_valid")).isEqualTo("1");
        assertThat(route.get("create_by")).isEqualTo("flyway");

        Map<String, String> policy = queryOne("SELECT access_mode, allowed_client_types, credential_requirement "
                + "FROM sgw_auth_policy WHERE policy_code = 'sgw-mobile-user'");
        assertThat(policy).isNotEmpty();
        assertThat(policy.get("access_mode")).isEqualTo("AUTHENTICATED");
        assertThat(policy.get("allowed_client_types")).isEqualTo("MOBILE");
        assertThat(policy.get("credential_requirement")).isEqualTo("TOKEN");

        long policies = count("SELECT COUNT(*) FROM sgw_auth_policy");
        long routes = count("SELECT COUNT(*) FROM sgw_route");
        rerunV9();
        rerunV9();
        assertThat(count("SELECT COUNT(*) FROM sgw_auth_policy")).as("V9 不新增策略，重跑不得多行")
                .isEqualTo(policies).isEqualTo(8);
        assertThat(count("SELECT COUNT(*) FROM sgw_route")).as("V9 重跑两次不得产生重复行")
                .isEqualTo(routes).isEqualTo(33);
        assertThat(count("SELECT COUNT(*) FROM (SELECT route_code FROM sgw_route "
                + "GROUP BY route_code HAVING COUNT(*) > 1) t")).as("路由编码唯一").isZero();

        execute("UPDATE sgw_route SET route_name = '管理员改名' WHERE route_code = 'mobile-crm-feedback-v1'");
        rerunV9();
        assertThat(text("SELECT route_name FROM sgw_route WHERE route_code = 'mobile-crm-feedback-v1'"))
                .as("重跑 V9 不得覆盖管理员修改")
                .isEqualTo("管理员改名");
    }

    @Test
    @Order(10)
    @DisplayName("V9 回滚口径：后续迁移置 enabled=0 / row_valid=0，禁止 DELETE")
    void v9RollbackDisablesWithoutDelete() throws SQLException {
        long routesBefore = count("SELECT COUNT(*) FROM sgw_route");
        execute("UPDATE sgw_route SET enabled = 0, row_valid = 0 WHERE route_code = 'mobile-crm-feedback-v1'");
        Map<String, String> route = queryOne("SELECT enabled, row_valid FROM sgw_route "
                + "WHERE route_code = 'mobile-crm-feedback-v1'");
        assertThat(route).isNotEmpty();
        assertThat(route.get("enabled")).isEqualTo("0");
        assertThat(route.get("row_valid")).isEqualTo("0");
        assertThat(count("SELECT COUNT(*) FROM sgw_route")).as("回滚禁止 DELETE，总行数不变")
                .isEqualTo(routesBefore).isEqualTo(33);
    }

    @Test
    @Order(11)
    @DisplayName("V10 售后服务网点路由精确契约落库，且可幂等重跑、不覆盖管理员修改")
    void v10ServiceNetworkRouteContractAndIdempotency() throws SQLException {
        Map<String, String> route = queryOne("SELECT route_name, description, priority, enabled, match_json, "
                + "target_type, target_value, client_types, transform_json, auth_policy_code, traffic_policy_code, "
                + "canary_policy_code, row_version, row_valid, create_by FROM sgw_route "
                + "WHERE route_code = 'mobile-service-network-v1'");
        assertThat(route).isNotEmpty();
        assertThat(route.get("route_name")).isEqualTo("手机售后服务网点");
        assertThat(route.get("description")).contains("/api/mobile/service-network/**").contains("afs-asc")
                .contains("sgw-mobile-user");
        assertThat(route.get("priority")).isEqualTo("273");
        assertThat(route.get("enabled")).isEqualTo("1");
        assertThat(Json.tree(route.get("match_json")).get("paths").toString())
                .isEqualTo("[\"/api/mobile/service-network/**\"]");
        for (String emptyField : List.of("methods", "hosts", "headers", "queryParams", "clientTypes")) {
            assertThat(Json.tree(route.get("match_json")).get(emptyField).size())
                    .as("match_json.%s 必须为空数组", emptyField).isZero();
        }
        assertThat(route.get("target_type")).isEqualTo("SERVICE");
        assertThat(route.get("target_value")).isEqualTo("afs-asc");
        assertThat(route.get("client_types")).isEqualTo("MOBILE");
        assertThat(route.get("transform_json")).isNull();
        assertThat(route.get("auth_policy_code")).isEqualTo("sgw-mobile-user");
        assertThat(route.get("traffic_policy_code")).isNull();
        assertThat(route.get("canary_policy_code")).isNull();
        assertThat(route.get("row_version")).isEqualTo("1");
        assertThat(route.get("row_valid")).isEqualTo("1");
        assertThat(route.get("create_by")).isEqualTo("flyway");

        Map<String, String> policy = queryOne("SELECT access_mode, allowed_client_types, credential_requirement "
                + "FROM sgw_auth_policy WHERE policy_code = 'sgw-mobile-user'");
        assertThat(policy).isNotEmpty();
        assertThat(policy.get("access_mode")).isEqualTo("AUTHENTICATED");
        assertThat(policy.get("allowed_client_types")).isEqualTo("MOBILE");
        assertThat(policy.get("credential_requirement")).isEqualTo("TOKEN");

        long policies = count("SELECT COUNT(*) FROM sgw_auth_policy");
        long routes = count("SELECT COUNT(*) FROM sgw_route");
        rerunV10();
        rerunV10();
        assertThat(count("SELECT COUNT(*) FROM sgw_auth_policy")).as("V10 不新增策略，重跑不得多行")
                .isEqualTo(policies).isEqualTo(8);
        assertThat(count("SELECT COUNT(*) FROM sgw_route")).as("V10 重跑两次不得产生重复行")
                .isEqualTo(routes).isEqualTo(33);
        assertThat(count("SELECT COUNT(*) FROM (SELECT route_code FROM sgw_route "
                + "GROUP BY route_code HAVING COUNT(*) > 1) t")).as("路由编码唯一").isZero();

        execute("UPDATE sgw_route SET route_name = '管理员改名' WHERE route_code = 'mobile-service-network-v1'");
        rerunV10();
        assertThat(text("SELECT route_name FROM sgw_route WHERE route_code = 'mobile-service-network-v1'"))
                .as("重跑 V10 不得覆盖管理员修改")
                .isEqualTo("管理员改名");
    }

    @Test
    @Order(12)
    @DisplayName("V10 回滚口径：后续迁移置 enabled=0 / row_valid=0，禁止 DELETE，路由数仍 30")
    void v10RollbackDisablesWithoutDelete() throws SQLException {
        long routesBefore = count("SELECT COUNT(*) FROM sgw_route");
        execute("UPDATE sgw_route SET enabled = 0, row_valid = 0 WHERE route_code = 'mobile-service-network-v1'");
        Map<String, String> route = queryOne("SELECT enabled, row_valid FROM sgw_route "
                + "WHERE route_code = 'mobile-service-network-v1'");
        assertThat(route).isNotEmpty();
        assertThat(route.get("enabled")).isEqualTo("0");
        assertThat(route.get("row_valid")).isEqualTo("0");
        assertThat(count("SELECT COUNT(*) FROM sgw_route")).as("回滚禁止 DELETE，总行数不变")
                .isEqualTo(routesBefore).isEqualTo(33);
        assertThat(count("SELECT COUNT(*) FROM sgw_route WHERE create_by = 'flyway'"))
                .as("种子路由数仍为 30").isEqualTo(30);
    }

    @Test
    @Order(13)
    @DisplayName("从 V9 升级到 V10：仅增量执行 V10，路由 29 行且售后网点路由落库")
    void upgradeFromV9AppliesV10() throws SQLException {
        String upgradeDb = "db_sgw_v9_upgrade_it";
        try (Connection connection = DriverManager.getConnection(serverUrl(), USERNAME, PASSWORD);
             Statement statement = connection.createStatement()) {
            statement.execute("DROP DATABASE IF EXISTS " + upgradeDb);
            statement.execute("CREATE DATABASE " + upgradeDb
                    + " DEFAULT CHARACTER SET utf8mb4 COLLATE utf8mb4_general_ci");
        }
        try {
            String upgradeUrl = "jdbc:mysql://" + InfrastructureCondition.MYSQL_HOST + ":"
                    + InfrastructureCondition.MYSQL_PORT + "/" + upgradeDb + "?useUnicode=true"
                    + "&characterEncoding=utf8&allowMultiQueries=true&allowPublicKeyRetrieval=true&useSSL=false"
                    + "&connectionTimeZone=UTC&forceConnectionTimeZoneToSession=true&preserveInstants=true";
            Flyway.configure()
                    .dataSource(upgradeUrl, USERNAME, PASSWORD)
                    .locations("classpath:db/migration")
                    .baselineOnMigrate(true)
                    .baselineVersion("1")
                    .validateOnMigrate(true)
                    .target("9")
                    .load()
                    .migrate();
            Flyway latest = Flyway.configure()
                    .dataSource(upgradeUrl, USERNAME, PASSWORD)
                    .locations("classpath:db/migration")
                    .baselineOnMigrate(true)
                    .baselineVersion("1")
                    .validateOnMigrate(true)
                    .target("10")
                    .load();
            assertThat(latest.migrate().migrationsExecuted).as("从 V9 升级仅执行 V10 增量迁移").isEqualTo(1);
            assertThat(latest.info().current().getVersion().getVersion()).isEqualTo("10");
            long routes = 0;
            try (Connection connection = DriverManager.getConnection(upgradeUrl, USERNAME, PASSWORD);
                 Statement statement = connection.createStatement();
                 ResultSet resultSet = statement.executeQuery(
                         "SELECT COUNT(*) FROM sgw_route WHERE create_by = 'flyway'")) {
                assertThat(resultSet.next()).isTrue();
                routes = resultSet.getLong(1);
            }
            assertThat(routes).as("升级后种子路由为 29 行").isEqualTo(29);
            try (Connection connection = DriverManager.getConnection(upgradeUrl, USERNAME, PASSWORD);
                 Statement statement = connection.createStatement();
                 ResultSet resultSet = statement.executeQuery(
                         "SELECT COUNT(*) FROM sgw_route WHERE route_code = 'mobile-service-network-v1'")) {
                assertThat(resultSet.next()).isTrue();
                assertThat(resultSet.getLong(1)).isEqualTo(1);
            }
        } finally {
            try (Connection connection = DriverManager.getConnection(serverUrl(), USERNAME, PASSWORD);
                 Statement statement = connection.createStatement()) {
                statement.execute("DROP DATABASE IF EXISTS " + upgradeDb);
            }
        }
    }

    @Test
    @Order(14)
    @DisplayName("V11 App 版本检查路由精确契约落库，且可幂等重跑、不覆盖管理员修改")
    void v11AppVersionRouteContractAndIdempotency() throws SQLException {
        Map<String, String> route = queryOne("SELECT route_name, description, priority, enabled, match_json, "
                + "target_type, target_value, client_types, transform_json, auth_policy_code, traffic_policy_code, "
                + "canary_policy_code, row_version, row_valid, create_by FROM sgw_route "
                + "WHERE route_code = 'mobile-app-version-v1'");
        assertThat(route).isNotEmpty();
        assertThat(route.get("route_name")).isEqualTo("手机App版本检查");
        assertThat(route.get("description")).contains("/api/mobile/app/version/v1/**").contains("mkt-cms")
                .contains("sgw-anon-mobile-content");
        assertThat(route.get("priority")).isEqualTo("274");
        assertThat(route.get("enabled")).isEqualTo("1");
        assertThat(Json.tree(route.get("match_json")).get("paths").toString())
                .isEqualTo("[\"/api/mobile/app/version/v1/**\"]");
        for (String emptyField : List.of("methods", "hosts", "headers", "queryParams", "clientTypes")) {
            assertThat(Json.tree(route.get("match_json")).get(emptyField).size())
                    .as("match_json.%s 必须为空数组", emptyField).isZero();
        }
        assertThat(route.get("target_type")).isEqualTo("SERVICE");
        assertThat(route.get("target_value")).isEqualTo("mkt-cms");
        assertThat(route.get("client_types")).isNull();
        assertThat(route.get("transform_json")).isNull();
        assertThat(route.get("auth_policy_code")).isEqualTo("sgw-anon-mobile-content");
        assertThat(route.get("traffic_policy_code")).isNull();
        assertThat(route.get("canary_policy_code")).isNull();
        assertThat(route.get("row_version")).isEqualTo("1");
        assertThat(route.get("row_valid")).isEqualTo("1");
        assertThat(route.get("create_by")).isEqualTo("flyway");

        Map<String, String> policy = queryOne("SELECT access_mode, allowed_client_types, required_scopes, "
                + "required_permissions, credential_requirement FROM sgw_auth_policy "
                + "WHERE policy_code = 'sgw-anon-mobile-content'");
        assertThat(policy).isNotEmpty();
        assertThat(policy.get("access_mode")).isEqualTo("ANONYMOUS");
        assertThat(policy.get("allowed_client_types")).isNull();
        assertThat(policy.get("required_scopes")).isNull();
        assertThat(policy.get("required_permissions")).isNull();
        assertThat(policy.get("credential_requirement")).isEqualTo("TOKEN");

        long policies = count("SELECT COUNT(*) FROM sgw_auth_policy");
        long routes = count("SELECT COUNT(*) FROM sgw_route");
        rerunV11();
        rerunV11();
        assertThat(count("SELECT COUNT(*) FROM sgw_auth_policy")).as("V11 不新增策略，重跑不得多行")
                .isEqualTo(policies).isEqualTo(8);
        assertThat(count("SELECT COUNT(*) FROM sgw_route")).as("V11 重跑两次不得产生重复行")
                .isEqualTo(routes).isEqualTo(33);
        assertThat(count("SELECT COUNT(*) FROM (SELECT route_code FROM sgw_route "
                + "GROUP BY route_code HAVING COUNT(*) > 1) t")).as("路由编码唯一").isZero();

        execute("UPDATE sgw_route SET route_name = '管理员改名' WHERE route_code = 'mobile-app-version-v1'");
        rerunV11();
        assertThat(text("SELECT route_name FROM sgw_route WHERE route_code = 'mobile-app-version-v1'"))
                .as("重跑 V11 不得覆盖管理员修改")
                .isEqualTo("管理员改名");
    }

    @Test
    @Order(15)
    @DisplayName("V11 回滚口径：后续迁移置 enabled=0 / row_valid=0，禁止 DELETE，路由数仍 30")
    void v11RollbackDisablesWithoutDelete() throws SQLException {
        long routesBefore = count("SELECT COUNT(*) FROM sgw_route");
        execute("UPDATE sgw_route SET enabled = 0, row_valid = 0 WHERE route_code = 'mobile-app-version-v1'");
        Map<String, String> route = queryOne("SELECT enabled, row_valid FROM sgw_route "
                + "WHERE route_code = 'mobile-app-version-v1'");
        assertThat(route).isNotEmpty();
        assertThat(route.get("enabled")).isEqualTo("0");
        assertThat(route.get("row_valid")).isEqualTo("0");
        assertThat(count("SELECT COUNT(*) FROM sgw_route")).as("回滚禁止 DELETE，总行数不变")
                .isEqualTo(routesBefore).isEqualTo(33);
        assertThat(count("SELECT COUNT(*) FROM sgw_route WHERE create_by = 'flyway'"))
                .as("种子路由数仍为 30").isEqualTo(30);
    }

    @Test
    @Order(16)
    @DisplayName("从 V10 升级到 V11：仅增量执行 V11，路由 30 行且 App 版本检查路由落库")
    void upgradeFromV10AppliesV11() throws SQLException {
        String upgradeDb = "db_sgw_v10_upgrade_it";
        try (Connection connection = DriverManager.getConnection(serverUrl(), USERNAME, PASSWORD);
             Statement statement = connection.createStatement()) {
            statement.execute("DROP DATABASE IF EXISTS " + upgradeDb);
            statement.execute("CREATE DATABASE " + upgradeDb
                    + " DEFAULT CHARACTER SET utf8mb4 COLLATE utf8mb4_general_ci");
        }
        try {
            String upgradeUrl = "jdbc:mysql://" + InfrastructureCondition.MYSQL_HOST + ":"
                    + InfrastructureCondition.MYSQL_PORT + "/" + upgradeDb + "?useUnicode=true"
                    + "&characterEncoding=utf8&allowMultiQueries=true&allowPublicKeyRetrieval=true&useSSL=false"
                    + "&connectionTimeZone=UTC&forceConnectionTimeZoneToSession=true&preserveInstants=true";
            Flyway.configure()
                    .dataSource(upgradeUrl, USERNAME, PASSWORD)
                    .locations("classpath:db/migration")
                    .baselineOnMigrate(true)
                    .baselineVersion("1")
                    .validateOnMigrate(true)
                    .target("10")
                    .load()
                    .migrate();
            Flyway latest = Flyway.configure()
                    .dataSource(upgradeUrl, USERNAME, PASSWORD)
                    .locations("classpath:db/migration")
                    .baselineOnMigrate(true)
                    .baselineVersion("1")
                    .validateOnMigrate(true)
                    .load();
            assertThat(latest.migrate().migrationsExecuted).as("从 V10 升级仅执行 V11 增量迁移").isEqualTo(1);
            assertThat(latest.info().current().getVersion().getVersion()).isEqualTo("11");
            long routes = 0;
            try (Connection connection = DriverManager.getConnection(upgradeUrl, USERNAME, PASSWORD);
                 Statement statement = connection.createStatement();
                 ResultSet resultSet = statement.executeQuery(
                         "SELECT COUNT(*) FROM sgw_route WHERE create_by = 'flyway'")) {
                assertThat(resultSet.next()).isTrue();
                routes = resultSet.getLong(1);
            }
            assertThat(routes).as("升级后种子路由为 30 行").isEqualTo(30);
            try (Connection connection = DriverManager.getConnection(upgradeUrl, USERNAME, PASSWORD);
                 Statement statement = connection.createStatement();
                 ResultSet resultSet = statement.executeQuery(
                         "SELECT COUNT(*) FROM sgw_route WHERE route_code = 'mobile-app-version-v1'")) {
                assertThat(resultSet.next()).isTrue();
                assertThat(resultSet.getLong(1)).isEqualTo(1);
            }
        } finally {
            try (Connection connection = DriverManager.getConnection(serverUrl(), USERNAME, PASSWORD);
                 Statement statement = connection.createStatement()) {
                statement.execute("DROP DATABASE IF EXISTS " + upgradeDb);
            }
        }
    }

    @AfterAll
    void dropTestDatabase() throws SQLException {
        try (Connection connection = DriverManager.getConnection(serverUrl(), USERNAME, PASSWORD);
             Statement statement = connection.createStatement()) {
            statement.execute("DROP DATABASE IF EXISTS " + DATABASE);
        }
    }

    private void rerunV8() throws SQLException {
        try (Connection connection = DriverManager.getConnection(url(), USERNAME, PASSWORD);
             Statement statement = connection.createStatement()) {
            statement.execute(SeedSql.loadV8());
        }
    }

    private void rerunV9() throws SQLException {
        try (Connection connection = DriverManager.getConnection(url(), USERNAME, PASSWORD);
             Statement statement = connection.createStatement()) {
            statement.execute(SeedSql.loadV9());
        }
    }

    private void rerunV10() throws SQLException {
        try (Connection connection = DriverManager.getConnection(url(), USERNAME, PASSWORD);
             Statement statement = connection.createStatement()) {
            statement.execute(SeedSql.loadV10());
        }
    }

    private void rerunV11() throws SQLException {
        try (Connection connection = DriverManager.getConnection(url(), USERNAME, PASSWORD);
             Statement statement = connection.createStatement()) {
            statement.execute(SeedSql.loadV11());
        }
    }

    private void rerunV6() throws SQLException {
        try (Connection connection = DriverManager.getConnection(url(), USERNAME, PASSWORD);
             Statement statement = connection.createStatement()) {
            statement.execute(SeedSql.loadV6());
        }
    }

    private void rerunV7() throws SQLException {
        try (Connection connection = DriverManager.getConnection(url(), USERNAME, PASSWORD);
             Statement statement = connection.createStatement()) {
            statement.execute(SeedSql.loadV7());
        }
    }

    private void rerunV4() throws SQLException {
        // allowMultiQueries=true：整脚本一次性重放，模拟运维手工重跑迁移
        try (Connection connection = DriverManager.getConnection(url(), USERNAME, PASSWORD);
             Statement statement = connection.createStatement()) {
            statement.execute(SeedSql.loadV4());
        }
    }

    private String fingerprint() throws SQLException {
        List<String> rows = new ArrayList<>();
        try (Connection connection = DriverManager.getConnection(url(), USERNAME, PASSWORD);
             Statement statement = connection.createStatement();
             ResultSet resultSet = statement.executeQuery(
                     "SELECT route_code, auth_policy_code, client_types FROM sgw_route ORDER BY route_code")) {
            while (resultSet.next()) {
                rows.add(resultSet.getString(1) + "|" + resultSet.getString(2) + "|" + resultSet.getString(3));
            }
        }
        return String.join("\n", rows);
    }

    private void execute(String sql) throws SQLException {
        try (Connection connection = DriverManager.getConnection(url(), USERNAME, PASSWORD);
             Statement statement = connection.createStatement()) {
            statement.execute(sql);
        }
    }

    private long count(String sql) throws SQLException {
        try (Connection connection = DriverManager.getConnection(url(), USERNAME, PASSWORD);
             Statement statement = connection.createStatement();
             ResultSet resultSet = statement.executeQuery(sql)) {
            assertThat(resultSet.next()).isTrue();
            return resultSet.getLong(1);
        }
    }

    private String text(String sql) throws SQLException {
        try (Connection connection = DriverManager.getConnection(url(), USERNAME, PASSWORD);
             Statement statement = connection.createStatement();
             ResultSet resultSet = statement.executeQuery(sql)) {
            return resultSet.next() ? resultSet.getString(1) : null;
        }
    }

    private Map<String, String> queryOne(String sql) throws SQLException {
        Map<String, String> row = new LinkedHashMap<>();
        try (Connection connection = DriverManager.getConnection(url(), USERNAME, PASSWORD);
             Statement statement = connection.createStatement();
             ResultSet resultSet = statement.executeQuery(sql)) {
            if (!resultSet.next()) {
                return row;
            }
            for (int index = 1; index <= resultSet.getMetaData().getColumnCount(); index++) {
                row.put(resultSet.getMetaData().getColumnLabel(index), resultSet.getString(index));
            }
        }
        return row;
    }

    private String serverUrl() {
        return "jdbc:mysql://" + InfrastructureCondition.MYSQL_HOST + ":" + InfrastructureCondition.MYSQL_PORT
                + "/?allowPublicKeyRetrieval=true&useSSL=false&connectionTimeZone=UTC"
                + "&forceConnectionTimeZoneToSession=true";
    }

    private String url() {
        return "jdbc:mysql://" + InfrastructureCondition.MYSQL_HOST + ":" + InfrastructureCondition.MYSQL_PORT
                + "/" + DATABASE + "?useUnicode=true&characterEncoding=utf8&allowMultiQueries=true"
                + "&allowPublicKeyRetrieval=true&useSSL=false&connectionTimeZone=UTC"
                + "&forceConnectionTimeZoneToSession=true&preserveInstants=true";
    }

}
