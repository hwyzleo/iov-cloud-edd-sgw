package net.hwyz.iov.cloud.edd.sgw.it;

import com.fasterxml.jackson.databind.JsonNode;
import io.jsonwebtoken.Jwts;
import net.hwyz.iov.cloud.edd.sgw.api.enums.AccessMode;
import net.hwyz.iov.cloud.edd.sgw.common.Json;
import net.hwyz.iov.cloud.edd.sgw.domain.catalog.SgwAppPathCatalog;
import net.hwyz.iov.cloud.edd.sgw.domain.model.AuthPolicy;
import net.hwyz.iov.cloud.edd.sgw.infrastructure.gateway.CompiledRoute;
import net.hwyz.iov.cloud.edd.sgw.infrastructure.gateway.CompiledSnapshot;
import net.hwyz.iov.cloud.edd.sgw.infrastructure.gateway.RouteMatcher;
import net.hwyz.iov.cloud.edd.sgw.infrastructure.gateway.SnapshotManager;
import net.hwyz.iov.cloud.edd.sgw.infrastructure.security.InternalHmacVerifier;
import net.hwyz.iov.cloud.edd.sgw.support.SeedSql;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.MethodOrderer;
import org.junit.jupiter.api.Order;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInstance;
import org.junit.jupiter.api.TestMethodOrder;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.reactive.AutoConfigureWebTestClient;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.reactive.server.EntityExchangeResult;
import org.springframework.mock.http.server.reactive.MockServerHttpRequest;
import org.springframework.test.web.reactive.server.WebTestClient;
import reactor.core.publisher.Mono;
import reactor.netty.DisposableServer;
import reactor.netty.http.server.HttpServer;

import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.RSAPublicKey;
import java.time.Duration;
import java.util.Arrays;
import java.util.Base64;
import java.util.Date;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * 服务网关基础设计集成测试（EDD-SGW-DSN-CR-001）；身份头分类与来源标记见 EDD-SGW-DSN-CR-002。
 * <p>
 * 使用本机 MySQL(db_sgw_it) + Redis + 本地模拟上游与 JWKS。
 *
 * @author hwyz_leo
 */
@ExtendWith(InfrastructureCondition.class)
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@AutoConfigureWebTestClient
@ActiveProfiles("it")
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
@TestMethodOrder(MethodOrderer.OrderAnnotation.class)
class SgwFoundationIT {

    private static final String ISSUER = "https://issuer.it";

    private static final String SECRET = "it-secret";

    private static final String ADMIN_PREFIX = "/api/service/sgw/v1";

    private static final AtomicInteger COUNTER = new AtomicInteger();

    private final Set<String> createdPolicies = new HashSet<>();

    private static DisposableServer upstream;

    private static DisposableServer jwks;

    private static DisposableServer appKeys;

    private static int upstreamPort;

    private static int jwksPort;

    private static int appKeysPort;

    private static final Map<String, String> APP_KEYS = new ConcurrentHashMap<>();

    private static KeyPair keyPair;

    @Autowired
    private WebTestClient client;

    @Autowired
    private JdbcTemplate jdbcTemplate;

    @Autowired
    private SnapshotManager snapshotManager;

    @DynamicPropertySource
    static void prepare(DynamicPropertyRegistry registry) {
        try {
            createDatabase();
            startUpstream();
            startJwks();
            startAppKeys();
            registry.add("sgw.runtime.direct-upstream-hosts",
                    () -> "127.0.0.1:" + upstreamPort + ",localhost:" + upstreamPort);
            registry.add("sgw.security.ciam.jwks-uri", () -> "http://127.0.0.1:" + jwksPort + "/jwks");
            registry.add("sgw.security.internal.clients.mpt", () -> SECRET);
            registry.add("sgw.security.app.base-uri",
                    () -> "http://127.0.0.1:" + appKeysPort + "/api/service/app-key/v1");
            // 本地服务发现：将种子路由 mkt-crm 指向本地回显上游，验证 /api/mobile/crm/v1/feedback/** 真实转发
            registry.add("spring.cloud.discovery.client.simple.instances.mkt-crm[0].instanceId",
                    () -> "mkt-crm-it");
            registry.add("spring.cloud.discovery.client.simple.instances.mkt-crm[0].serviceId",
                    () -> "mkt-crm");
            registry.add("spring.cloud.discovery.client.simple.instances.mkt-crm[0].host",
                    () -> "127.0.0.1");
            registry.add("spring.cloud.discovery.client.simple.instances.mkt-crm[0].port",
                    () -> upstreamPort);
            registry.add("spring.cloud.discovery.client.simple.instances.mkt-crm[0].secure",
                    () -> false);
            // 本地服务发现：将种子路由 mkt-cms 指向本地回显上游，验证 /api/mobile/service/v1/** 真实转发
            registry.add("spring.cloud.discovery.client.simple.instances.mkt-cms[0].instanceId",
                    () -> "mkt-cms-it");
            registry.add("spring.cloud.discovery.client.simple.instances.mkt-cms[0].serviceId",
                    () -> "mkt-cms");
            registry.add("spring.cloud.discovery.client.simple.instances.mkt-cms[0].host",
                    () -> "127.0.0.1");
            registry.add("spring.cloud.discovery.client.simple.instances.mkt-cms[0].port",
                    () -> upstreamPort);
            registry.add("spring.cloud.discovery.client.simple.instances.mkt-cms[0].secure",
                    () -> false);
            // 本地服务发现：将种子路由 iov-es 指向本地回显上游，验证 /api/mobile/energy/** 真实转发
            registry.add("spring.cloud.discovery.client.simple.instances.iov-es[0].instanceId",
                    () -> "iov-es-it");
            registry.add("spring.cloud.discovery.client.simple.instances.iov-es[0].serviceId",
                    () -> "iov-es");
            registry.add("spring.cloud.discovery.client.simple.instances.iov-es[0].host",
                    () -> "127.0.0.1");
            registry.add("spring.cloud.discovery.client.simple.instances.iov-es[0].port",
                    () -> upstreamPort);
            registry.add("spring.cloud.discovery.client.simple.instances.iov-es[0].secure",
                    () -> false);
            // 本地服务发现：将种子路由 afs-asc 指向本地回显上游，验证 /api/mobile/service-network/** 真实转发
            registry.add("spring.cloud.discovery.client.simple.instances.afs-asc[0].instanceId",
                    () -> "afs-asc-it");
            registry.add("spring.cloud.discovery.client.simple.instances.afs-asc[0].serviceId",
                    () -> "afs-asc");
            registry.add("spring.cloud.discovery.client.simple.instances.afs-asc[0].host",
                    () -> "127.0.0.1");
            registry.add("spring.cloud.discovery.client.simple.instances.afs-asc[0].port",
                    () -> upstreamPort);
            registry.add("spring.cloud.discovery.client.simple.instances.afs-asc[0].secure",
                    () -> false);
            registry.add("sgw.security.app.key-refresh-interval-seconds", () -> "1");
            registry.add("sgw.security.app.negative-cache-ttl-seconds", () -> "1");
            registry.add("sgw.security.app.mismatch-refresh-cooldown-millis", () -> "0");
            registry.add("sgw.security.app.clock-skew-seconds", () -> "300");
            registry.add("spring.datasource.url", () -> "jdbc:mysql://" + InfrastructureCondition.MYSQL_HOST
                    + ":" + InfrastructureCondition.MYSQL_PORT + "/db_sgw_it"
                    + "?useUnicode=true&characterEncoding=utf8&allowMultiQueries=true"
                    + "&allowPublicKeyRetrieval=true&useSSL=false&connectionTimeZone=UTC"
                    + "&forceConnectionTimeZoneToSession=true&preserveInstants=true");
            registry.add("spring.datasource.username", () -> "root");
            registry.add("spring.datasource.password", () -> "9jpHx:G9NBM@Wst");
            registry.add("spring.data.redis.host", () -> InfrastructureCondition.REDIS_HOST);
            registry.add("spring.data.redis.port", () -> InfrastructureCondition.REDIS_PORT);
            registry.add("spring.cloud.nacos.config.enabled", () -> "false");
            registry.add("spring.cloud.nacos.discovery.enabled", () -> "false");
            registry.add("spring.cloud.service-registry.auto-registration.enabled", () -> "false");
            // 本机可能已运行网关实例/本地 Nacos 远程配置（含 server.port），
            // 此处强制 RANDOM_PORT 语义，避免集成测试与常驻进程抢端口而失败。
            registry.add("server.port", () -> "0");
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    @BeforeEach
    void resetState() {
        for (String table : List.of("sgw_config_change_log", "sgw_instance_publication", "sgw_publication",
                "sgw_config_version", "sgw_route", "sgw_auth_policy", "sgw_traffic_policy",
                "sgw_canary_policy", "sgw_instance_state")) {
            jdbcTemplate.execute("DELETE FROM " + table);
        }
        jdbcTemplate.execute("UPDATE sgw_config_workspace SET draft_revision = 0, target_version_no = NULL, "
                + "row_version = 1 WHERE id = 1");
        createdPolicies.clear();
    }

    @Test
    @Order(1)
    @DisplayName("未加载有效快照时就绪探针为未就绪")
    void readinessRequiresSnapshot() {
        EntityExchangeResult<String> result = client.get().uri("/actuator/health/readiness")
                .exchange().expectBody(String.class).returnResult();
        assertThat(result.getStatus().value()).isEqualTo(503);
        assertThat(result.getResponseBody()).contains("DOWN");
    }

    @Test
    @Order(2)
    @DisplayName("管理接口强制校验内部签名")
    void adminRequiresSignature() {
        client.get().uri(ADMIN_PREFIX + "/routes").exchange().expectStatus().isUnauthorized();
    }

    @Test
    @Order(3)
    @DisplayName("发布后受保护路由按验证声明转发并清洗身份头")
    void publishAndForwardWithIdentity() {
        String authCode = createAuthPolicy("user-policy", List.of("vehicle.read"), List.of("edd:vehicle:read"));
        String routeCode = "protected-echo-" + COUNTER.incrementAndGet();
        createRoute(Map.of(
                "routeCode", routeCode,
                "routeName", "受保护回显",
                "priority", 100,
                "enabled", true,
                "match", Map.of("paths", List.of("/echo"), "methods", List.of("GET"),
                        "clientTypes", List.of("MOBILE")),
                "target", Map.of("type", "HTTP", "uri", "http://127.0.0.1:" + upstreamPort + "/echo"),
                "authPolicyCode", authCode));
        JsonNode publication = publishAndWait();
        assertThat(publication.get("status").asText()).isEqualTo("SUCCEEDED");
        assertThat(publication.get("instances")).isNotEmpty();

        EntityExchangeResult<String> response = client.get().uri("/echo")
                .header("Authorization", "Bearer " + token("MOBILE", "VIN1",
                        "vehicle.read perm:edd:vehicle:read"))
                .header("X-Client-Type", "MOBILE")
                .header("X-Client-Id", "client-1")
                .header("X-Device-Id", "forged-device")
                .header("X-User-Id", "forged-user")
                .header("X-Vin", "FORGED-VIN")
                .header("X-Scope", "forged.scope")
                .header("X-Identity-Source", "DECLARED")
                .exchange().expectBody(String.class).returnResult();
        assertThat(response.getStatus().value()).as(response.getResponseBody()).isEqualTo(200);
        assertThat(response.getResponseBody()).isEqualTo("ok");
        assertThat(response.getResponseHeaders().getFirst("X-Echo-User")).isEqualTo("user-1");
        assertThat(response.getResponseHeaders().getFirst("X-Echo-Vin")).isEqualTo("VIN1");
        assertThat(response.getResponseHeaders().getFirst("X-Echo-Scope")).doesNotContain("forged");
        assertThat(response.getResponseHeaders().getFirst("X-Echo-Device")).isEqualTo("device-1");
        assertThat(response.getResponseHeaders().getFirst("X-Echo-Client-Id")).isEqualTo("client-1");
        assertThat(response.getResponseHeaders().getFirst("X-Echo-Client-Type")).isEqualTo("MOBILE");
        assertThat(response.getResponseHeaders().getFirst("X-Echo-Identity-Source")).isEqualTo("CIAM");
        assertThat(response.getResponseHeaders().getFirst("X-Request-Id")).isNotBlank();
    }

    @Test
    @Order(4)
    @DisplayName("匿名路由透传声明型客户端设备元数据并标记身份来源，不传播认证身份")
    void anonymousRouteKeepsDeclaredMetadata() {
        String routeCode = "anonymous-echo-" + COUNTER.incrementAndGet();
        createRoute(Map.of(
                "routeCode", routeCode,
                "routeName", "匿名回显",
                "priority", 100,
                "enabled", true,
                "match", Map.of("paths", List.of("/echo-anon"), "methods", List.of("GET"),
                        "clientTypes", List.of("MOBILE")),
                "target", Map.of("type", "HTTP", "uri", "http://127.0.0.1:" + upstreamPort + "/echo-anon"),
                "authPolicyCode", anonymousPolicy()));
        publishAndWait();

        EntityExchangeResult<String> response = client.get().uri("/echo-anon")
                .header("X-Client-Id", "iphone-capp")
                .header("X-Client-Type", "MOBILE")
                .header("X-Device-Id", "device-declared")
                .header("X-Platform", "ios")
                .header("X-Identity-Source", "CIAM")
                .header("X-User-Id", "forged-user")
                .header("X-Vin", "FORGED-VIN")
                .header("X-Scope", "forged.scope")
                .header("X-Internal-Client", "mpt")
                .exchange().expectBody(String.class).returnResult();
        assertThat(response.getStatus().value()).as(response.getResponseBody()).isEqualTo(200);
        assertThat(response.getResponseHeaders().getFirst("X-Echo-Client-Id")).isEqualTo("iphone-capp");
        assertThat(response.getResponseHeaders().getFirst("X-Echo-Client-Type")).isEqualTo("MOBILE");
        assertThat(response.getResponseHeaders().getFirst("X-Echo-Device")).isEqualTo("device-declared");
        assertThat(response.getResponseHeaders().getFirst("X-Echo-Identity-Source")).isEqualTo("DECLARED");
        assertThat(response.getResponseHeaders().getFirst("X-Echo-User")).isEqualTo("none");
        assertThat(response.getResponseHeaders().getFirst("X-Echo-Vin")).isEqualTo("none");
        assertThat(response.getResponseHeaders().getFirst("X-Echo-Scope")).isEqualTo("none");
    }

    @Test
    @Order(5)
    @DisplayName("未匹配路由返回 404，缺失令牌返回 401，权限不足返回 403")
    void errorContract() {
        String authCode = createAuthPolicy("strict-policy", List.of("admin.write"), List.of("edd:admin:write"));
        String routeCode = "strict-echo-" + COUNTER.incrementAndGet();
        createRoute(Map.of(
                "routeCode", routeCode,
                "routeName", "严格路由",
                "priority", 100,
                "enabled", true,
                "match", Map.of("paths", List.of("/echo-strict"), "methods", List.of("GET")),
                "target", Map.of("type", "HTTP", "uri", "http://127.0.0.1:" + upstreamPort + "/echo"),
                "authPolicyCode", authCode));
        publishAndWait();

        assertError(client.get().uri("/no-such-route").exchange(), 404, "SGW-404001");
        assertError(client.get().uri("/echo-strict").exchange(), 401, "SGW-401001");
        assertError(client.get().uri("/echo-strict")
                .header("Authorization", "Bearer " + token("MOBILE", "VIN1", "vehicle.read"))
                .exchange(), 403, "SGW-403001");
        assertError(client.get().uri("/echo-strict")
                .header("Authorization", "Bearer " + token("MOBILE", "VIN1", "admin.write perm:edd:admin:write"))
                .header("X-Client-Type", "IVI")
                .exchange(), 401, "SGW-401001");
    }

    @Test
    @Order(6)
    @DisplayName("集群限流超限返回 429")
    void rateLimited() {
        String authCode = createAuthPolicy("rate-policy", List.of(), List.of());
        String trafficCode = createTrafficPolicy("burst-" + COUNTER.incrementAndGet(), 300, 3000,
                List.of(Map.of("dimension", "ROUTE", "replenishPerSecond", 1,
                        "burstCapacity", 1, "failureMode", "FAIL_CLOSED")), null);
        String routeCode = "rate-echo-" + COUNTER.incrementAndGet();
        createRoute(Map.of(
                "routeCode", routeCode,
                "routeName", "限流路由",
                "priority", 100,
                "enabled", true,
                "match", Map.of("paths", List.of("/echo-rate"), "methods", List.of("GET")),
                "target", Map.of("type", "HTTP", "uri", "http://127.0.0.1:" + upstreamPort + "/echo"),
                "authPolicyCode", authCode,
                "trafficPolicyCode", trafficCode));
        publishAndWait();

        String token = token("MOBILE", "VIN1", "");
        assertThat(client.get().uri("/echo-rate").header("Authorization", "Bearer " + token)
                .exchange().expectBody(String.class).returnResult().getStatus().value()).isEqualTo(200);
        assertError(client.get().uri("/echo-rate").header("Authorization", "Bearer " + token).exchange(),
                429, "SGW-429001");
    }

    @Test
    @Order(7)
    @DisplayName("上游响应超时返回 504")
    void upstreamTimeout() {
        String trafficCode = createTrafficPolicy("timeout-" + COUNTER.incrementAndGet(), 300, 300, List.of(), null);
        String routeCode = "slow-echo-" + COUNTER.incrementAndGet();
        createRoute(Map.of(
                "routeCode", routeCode,
                "routeName", "慢路由",
                "priority", 100,
                "enabled", true,
                "match", Map.of("paths", List.of("/slow"), "methods", List.of("GET")),
                "target", Map.of("type", "HTTP", "uri", "http://127.0.0.1:" + upstreamPort + "/slow"),
                "authPolicyCode", anonymousPolicy(),
                "trafficPolicyCode", trafficCode));
        publishAndWait();
        assertError(client.get().uri("/slow").exchange(), 504, "SGW-504001");
    }

    @Test
    @Order(8)
    @DisplayName("灰度策略将稳定键确定性分配到加权目标")
    void canaryRouting() {
        String canaryCode = "canary-" + COUNTER.incrementAndGet();
        adminJson(HttpMethod.POST, ADMIN_PREFIX + "/policies/canary", Map.of(
                "policyCode", canaryCode,
                "policyName", "灰度",
                "stableKey", "SOURCE_IP",
                "enabled", true,
                "rules", List.of(Map.of(
                        "priority", 10,
                        "conditions", Map.of("clientTypes", List.of("MOBILE")),
                        "targets", List.of(
                                Map.of("type", "HTTP", "uri", "http://127.0.0.1:" + upstreamPort + "/v2", "weight", 100))))));
        String authCode = createAuthPolicy("canary-policy", List.of(), List.of());
        String routeCode = "canary-echo-" + COUNTER.incrementAndGet();
        createRoute(Map.of(
                "routeCode", routeCode,
                "routeName", "灰度路由",
                "priority", 100,
                "enabled", true,
                "match", Map.of("paths", List.of("/canary"), "methods", List.of("GET"),
                        "clientTypes", List.of("MOBILE")),
                "target", Map.of("type", "HTTP", "uri", "http://127.0.0.1:" + upstreamPort + "/v1"),
                "authPolicyCode", authCode,
                "canaryPolicyCode", canaryCode));
        publishAndWait();
        String token = token("MOBILE", "VIN1", "");
        for (int i = 0; i < 3; i++) {
            EntityExchangeResult<String> response = client.get().uri("/canary")
                    .header("Authorization", "Bearer " + token)
                    .header("X-Client-Type", "MOBILE")
                    .exchange().expectBody(String.class).returnResult();
            assertThat(response.getStatus().value()).isEqualTo(200);
            assertThat(response.getResponseBody()).isEqualTo("v2");
        }
    }

    @Test
    @Order(9)
    @DisplayName("草稿不影响线上，发布切换版本，回滚恢复历史行为并可对比版本差异")
    void draftPublishRollbackAndDiff() {
        String routeCode = "rollback-echo";
        createRoute(Map.of(
                "routeCode", routeCode,
                "routeName", "回滚路由",
                "priority", 100,
                "enabled", true,
                "match", Map.of("paths", List.of("/echo"), "methods", List.of("GET")),
                "target", Map.of("type", "HTTP", "uri", "http://127.0.0.1:" + upstreamPort + "/echo"),
                "authPolicyCode", anonymousPolicy()));
        publishAndWait();
        assertThat(client.get().uri("/echo").exchange().expectBody(String.class)
                .returnResult().getStatus().value()).isEqualTo(200);

        JsonNode route = getRoute(routeCode);
        updateRoute(routeCode, Map.of(
                "routeCode", routeCode,
                "routeName", "回滚路由",
                "priority", 100,
                "enabled", true,
                "match", Map.of("paths", List.of("/echo-anon"), "methods", List.of("GET")),
                "target", Map.of("type", "HTTP", "uri", "http://127.0.0.1:" + upstreamPort + "/echo-anon"),
                "authPolicyCode", anonymousPolicy(),
                "rowVersion", route.get("rowVersion").asInt()));
        assertThat(client.get().uri("/echo").exchange().expectBody(String.class)
                .returnResult().getStatus().value()).isEqualTo(200);
        assertError(client.get().uri("/echo-anon").exchange(), 404, "SGW-404001");

        JsonNode second = publishAndWait();
        long secondVersion = second.get("targetVersionNo").asLong();
        assertThat(client.get().uri("/echo").exchange().expectBody(String.class)
                .returnResult().getStatus().value()).isEqualTo(404);
        assertThat(client.get().uri("/echo-anon").exchange().expectBody(String.class)
                .returnResult().getStatus().value()).isEqualTo(200);

        JsonNode diff = adminJson(HttpMethod.GET,
                ADMIN_PREFIX + "/config-versions/diff?from=1&to=" + secondVersion, null);
        assertThat(diff.get("items").toString()).contains("MODIFIED");

        long draftRevision = workspace().get("draftRevision").asLong();
        JsonNode rollback = adminJson(HttpMethod.POST,
                ADMIN_PREFIX + "/config-versions/1/rollback", Map.of("draftRevision", draftRevision));
        rollback = waitPublication(rollback.get("publicationId").asText());
        assertThat(rollback.get("type").asText()).isEqualTo("ROLLBACK");
        assertThat(rollback.get("status").asText()).isEqualTo("SUCCEEDED");
        assertThat(client.get().uri("/echo").exchange().expectBody(String.class)
                .returnResult().getStatus().value()).isEqualTo(200);
        assertThat(client.get().uri("/echo-anon").exchange().expectBody(String.class)
                .returnResult().getStatus().value()).isEqualTo(404);

        JsonNode detail = adminJson(HttpMethod.GET, ADMIN_PREFIX + "/config-versions/1", null);
        assertThat(detail.get("checksum").asText()).isNotBlank();
        assertThat(detail.get("snapshot").get("routes")).isNotEmpty();
    }

    @Test
    @Order(9)
    @DisplayName("上游 5xx 达到熔断条件后返回 503")
    void circuitBreakerOpens() {
        String trafficCode = "cb-" + COUNTER.incrementAndGet();
        adminJson(HttpMethod.POST, ADMIN_PREFIX + "/policies/traffic", Map.of(
                "policyCode", trafficCode,
                "policyName", "熔断",
                "connectTimeoutMillis", 300,
                "responseTimeoutMillis", 3000,
                "circuitBreaker", Map.of(
                        "slidingWindowSize", 2,
                        "minimumNumberOfCalls", 2,
                        "failureRateThreshold", 50,
                        "slowCallRateThreshold", 100,
                        "slowCallDurationMillis", 1000,
                        "waitDurationInOpenStateMillis", 10000,
                        "permittedCallsInHalfOpenState", 1),
                "enabled", true));
        createRoute(Map.of(
                "routeCode", "cb-route-" + COUNTER.incrementAndGet(),
                "routeName", "熔断路由",
                "priority", 100,
                "enabled", true,
                "match", Map.of("paths", List.of("/fail"), "methods", List.of("GET")),
                "target", Map.of("type", "HTTP", "uri", "http://127.0.0.1:" + upstreamPort + "/fail"),
                "authPolicyCode", anonymousPolicy(),
                "trafficPolicyCode", trafficCode));
        publishAndWait();
        for (int i = 0; i < 2; i++) {
            assertThat(client.get().uri("/fail").exchange().expectBody(String.class)
                    .returnResult().getStatus().value()).isEqualTo(500);
        }
        assertError(client.get().uri("/fail").exchange(), 503, "SGW-503002");
    }

    @Test
    @Order(10)
    @DisplayName("非失败发布不允许重试")
    void retryRejectsSucceededPublication() {
        createRoute(Map.of(
                "routeCode", "retry-route",
                "routeName", "重试路由",
                "priority", 100,
                "enabled", true,
                "match", Map.of("paths", List.of("/echo"), "methods", List.of("GET")),
                "target", Map.of("type", "HTTP", "uri", "http://127.0.0.1:" + upstreamPort + "/echo"),
                "authPolicyCode", anonymousPolicy()));
        JsonNode publication = publishAndWait();
        assertError(signed(HttpMethod.POST, ADMIN_PREFIX + "/publications",
                Map.of("publicationId", publication.get("publicationId").asText())),
                409, "SGW-409001");
    }

    @Test
    @Order(11)
    @DisplayName("管理请求 nonce 不可重放")
    void replayRejected() {
        String timestamp = String.valueOf(System.currentTimeMillis());
        String nonce = UUID.randomUUID().toString();
        String signature = sign("GET", ADMIN_PREFIX + "/workspace", "", timestamp, nonce);
        WebTestClient.ResponseSpec first = client.get().uri(ADMIN_PREFIX + "/workspace")
                .header("X-Internal-Client", "mpt")
                .header("X-Internal-Timestamp", timestamp)
                .header("X-Internal-Nonce", nonce)
                .header("X-Internal-Signature", signature)
                .exchange();
        first.expectStatus().isOk();
        assertError(client.get().uri(ADMIN_PREFIX + "/workspace")
                .header("X-Internal-Client", "mpt")
                .header("X-Internal-Timestamp", timestamp)
                .header("X-Internal-Nonce", nonce)
                .header("X-Internal-Signature", signature)
                .exchange(), 401, "SGW-401001");
    }

    @Test
    @Order(12)
    @DisplayName("导出结构化配置且不包含任何密钥")
    void exportExcludesSecrets() {
        createRoute(Map.of(
                "routeCode", "export-route",
                "routeName", "导出路由",
                "priority", 100,
                "enabled", true,
                "match", Map.of("paths", List.of("/echo"), "methods", List.of("GET")),
                "target", Map.of("type", "HTTP", "uri", "http://127.0.0.1:" + upstreamPort + "/echo"),
                "authPolicyCode", anonymousPolicy()));
        JsonNode export = adminJson(HttpMethod.GET, ADMIN_PREFIX + "/exports/config", null);
        String content = export.get("content").asText();
        assertThat(content).contains("export-route");
        assertThat(content).doesNotContain(SECRET);
        assertThat(content.toLowerCase()).doesNotContain("password");
    }

    @Test
    @Order(23)
    @DisplayName("可选认证（OPTIONAL）双向语义：无令牌匿名、带令牌注入身份、坏令牌 401 不降级（TC-006-1..4）")
    void optionalRouteDualSemantics() {
        String authCode = optionalPolicy();
        String routeCode = "optional-echo-" + COUNTER.incrementAndGet();
        createRoute(Map.of(
                "routeCode", routeCode,
                "routeName", "可选认证回显",
                "priority", 100,
                "enabled", true,
                "match", Map.of("paths", List.of("/echo-optional"), "methods", List.of("GET")),
                "target", Map.of("type", "HTTP", "uri", "http://127.0.0.1:" + upstreamPort + "/echo-optional"),
                "authPolicyCode", authCode));
        publishAndWait();

        // ① 无令牌：按匿名语义转发，标记 DECLARED，伪造身份头被清洗，声明元数据透传
        EntityExchangeResult<String> anonymous = client.get().uri("/echo-optional")
                .header("X-Client-Id", "iphone-capp")
                .header("X-Client-Type", "MOBILE")
                .header("X-Device-Id", "device-declared")
                .header("X-User-Id", "forged-user")
                .header("X-Vin", "FORGED-VIN")
                .header("X-Scope", "forged.scope")
                .header("X-Identity-Source", "CIAM")
                .exchange().expectBody(String.class).returnResult();
        assertThat(anonymous.getStatus().value()).as(anonymous.getResponseBody()).isEqualTo(200);
        assertThat(anonymous.getResponseHeaders().getFirst("X-Echo-User")).isEqualTo("none");
        assertThat(anonymous.getResponseHeaders().getFirst("X-Echo-Vin")).isEqualTo("none");
        assertThat(anonymous.getResponseHeaders().getFirst("X-Echo-Scope")).isEqualTo("none");
        assertThat(anonymous.getResponseHeaders().getFirst("X-Echo-Identity-Source")).isEqualTo("DECLARED");
        assertThat(anonymous.getResponseHeaders().getFirst("X-Echo-Client-Id")).isEqualTo("iphone-capp");
        assertThat(anonymous.getResponseHeaders().getFirst("X-Echo-Device")).isEqualTo("device-declared");

        // ② 带有效令牌：验签成功，注入令牌身份并标记 CIAM
        EntityExchangeResult<String> authenticated = client.get().uri("/echo-optional")
                .header("Authorization", "Bearer " + token("MOBILE", "VIN1", ""))
                .header("X-User-Id", "forged-user")
                .header("X-Vin", "FORGED-VIN")
                .exchange().expectBody(String.class).returnResult();
        assertThat(authenticated.getStatus().value()).as(authenticated.getResponseBody()).isEqualTo(200);
        assertThat(authenticated.getResponseHeaders().getFirst("X-Echo-User")).isEqualTo("user-1");
        assertThat(authenticated.getResponseHeaders().getFirst("X-Echo-Vin")).isEqualTo("VIN1");
        assertThat(authenticated.getResponseHeaders().getFirst("X-Echo-Identity-Source")).isEqualTo("CIAM");

        // ③ 客户端类型不被策略允许：403，不得因「令牌有效」而放行
        assertError(client.get().uri("/echo-optional")
                .header("Authorization", "Bearer " + token("IVI", "VIN1", ""))
                .exchange(), 403, "SGW-403001");

        // ④ 坏令牌：401 SGW-401001，绝不降级匿名
        assertError(client.get().uri("/echo-optional")
                .header("Authorization", "Bearer not-a-valid-token")
                .exchange(), 401, "SGW-401001");
    }

    @Test
    @Order(24)
    @DisplayName("可选认证（OPTIONAL）校验门禁：禁 scope/权限点、禁签名维度、车控前缀 400（TC-006-5）")
    void optionalModeValidation() {
        // ① 不允许声明 scope / 权限点
        assertError(signed(HttpMethod.POST, ADMIN_PREFIX + "/policies/auth", Map.of(
                "policyCode", "optional-scope-" + COUNTER.incrementAndGet(),
                "policyName", "可选认证带 scope",
                "accessMode", "OPTIONAL",
                "allowedClientTypes", List.of("MOBILE"),
                "requiredScopes", List.of("vehicle.read"),
                "enabled", true)), 400, "SGW-400001");

        // ② 不允许签名凭据维度（仅 TOKEN）
        assertError(signed(HttpMethod.POST, ADMIN_PREFIX + "/policies/auth", Map.of(
                "policyCode", "optional-sign-" + COUNTER.incrementAndGet(),
                "policyName", "可选认证带签名",
                "accessMode", "OPTIONAL",
                "credentialRequirement", "SIGNATURE",
                "allowedClientTypes", List.of("MOBILE"),
                "enabled", true)), 400, "SGW-400001");

        // ③ 必须声明允许的客户端类型
        assertError(signed(HttpMethod.POST, ADMIN_PREFIX + "/policies/auth", Map.of(
                "policyCode", "optional-noclient-" + COUNTER.incrementAndGet(),
                "policyName", "可选认证缺客户端类型",
                "accessMode", "OPTIONAL",
                "enabled", true)), 400, "SGW-400001");

        // ④ 车控前缀配 OPTIONAL：保存口校验即被拒（INV-1）
        String authCode = optionalPolicy();
        assertError(signed(HttpMethod.POST, ADMIN_PREFIX + "/routes", Map.of(
                "routeCode", "optional-unlock-" + COUNTER.incrementAndGet(),
                "routeName", "车控可选认证",
                "priority", 100,
                "enabled", true,
                "match", Map.of("paths", List.of("/unlockVehicle"), "methods", List.of("POST")),
                "target", Map.of("type", "SERVICE", "serviceId", "rvc-service"),
                "authPolicyCode", authCode)), 400, "SGW-400001");
    }

    @Test
    @Order(25)
    @DisplayName("服务页路由：/api/mobile/service/v1/** 转发 mkt-cms，匿名清洗/令牌注入/坏令牌 401 不降级（CR-007）")
    void servicePageRouteForwardsToMktCmsWithOptionalSemantics() {
        reseed();
        Map<String, Object> seed = jdbcTemplate.queryForMap(
                "SELECT r.target_type, r.target_value, r.match_json, p.access_mode, p.allowed_client_types, "
                        + "p.required_scopes, p.required_permissions, p.credential_requirement "
                        + "FROM sgw_route r JOIN sgw_auth_policy p ON p.policy_code = r.auth_policy_code "
                        + "WHERE r.route_code = 'mobile-service-v1'");
        assertThat(seed.get("target_type")).isEqualTo("SERVICE");
        assertThat(seed.get("target_value")).isEqualTo("mkt-cms");
        assertThat(String.valueOf(seed.get("match_json"))).contains("/api/mobile/service/v1/**");
        assertThat(seed.get("access_mode")).isEqualTo("OPTIONAL");
        assertThat(seed.get("allowed_client_types")).isEqualTo("MOBILE");
        assertThat(seed.get("required_scopes")).isNull();
        assertThat(seed.get("required_permissions")).isNull();
        assertThat(seed.get("credential_requirement")).isEqualTo("TOKEN");
        publishAndWait();

        // ① 无令牌：匿名清洗伪造身份头、不注入身份，声明型元数据透传，标记 DECLARED
        EntityExchangeResult<String> anonymous = client.get().uri("/api/mobile/service/v1/pages/current")
                .header("X-Client-Id", "iphone-capp")
                .header("X-Client-Type", "MOBILE")
                .header("X-Device-Id", "device-declared")
                .header("X-User-Id", "forged-user")
                .header("X-Username", "forged-name")
                .header("X-Vin", "FORGED-VIN")
                .header("X-Scope", "forged.scope")
                .header("X-Internal-Client", "mpt")
                .header("X-Identity-Source", "CIAM")
                .exchange().expectBody(String.class).returnResult();
        assertThat(anonymous.getStatus().value()).as(anonymous.getResponseBody()).isEqualTo(200);
        assertThat(anonymous.getResponseBody()).isEqualTo("ok");
        assertThat(anonymous.getResponseHeaders().getFirst("X-Echo-Path"))
                .isEqualTo("/api/mobile/service/v1/pages/current");
        assertThat(anonymous.getResponseHeaders().getFirst("X-Echo-User")).isEqualTo("none");
        assertThat(anonymous.getResponseHeaders().getFirst("X-Echo-Vin")).isEqualTo("none");
        assertThat(anonymous.getResponseHeaders().getFirst("X-Echo-Scope")).isEqualTo("none");
        assertThat(anonymous.getResponseHeaders().getFirst("X-Echo-Identity-Source")).isEqualTo("DECLARED");
        assertThat(anonymous.getResponseHeaders().getFirst("X-Echo-Client-Id")).isEqualTo("iphone-capp");
        assertThat(anonymous.getResponseHeaders().getFirst("X-Echo-Client-Type")).isEqualTo("MOBILE");
        assertThat(anonymous.getResponseHeaders().getFirst("X-Echo-Device")).isEqualTo("device-declared");

        // ② 有效令牌：验签成功注入受信身份头，标记 CIAM
        EntityExchangeResult<String> authenticated = client.get().uri("/api/mobile/service/v1/pages/current")
                .header("Authorization", "Bearer " + token("MOBILE", "VIN1", ""))
                .header("X-User-Id", "forged-user")
                .header("X-Vin", "FORGED-VIN")
                .header("X-Identity-Source", "DECLARED")
                .exchange().expectBody(String.class).returnResult();
        assertThat(authenticated.getStatus().value()).as(authenticated.getResponseBody()).isEqualTo(200);
        assertThat(authenticated.getResponseHeaders().getFirst("X-Echo-Path"))
                .isEqualTo("/api/mobile/service/v1/pages/current");
        assertThat(authenticated.getResponseHeaders().getFirst("X-Echo-User")).isEqualTo("user-1");
        assertThat(authenticated.getResponseHeaders().getFirst("X-Echo-Client-Id")).isEqualTo("client-1");
        assertThat(authenticated.getResponseHeaders().getFirst("X-Echo-Client-Type")).isEqualTo("MOBILE");
        assertThat(authenticated.getResponseHeaders().getFirst("X-Echo-Device")).isEqualTo("device-1");
        assertThat(authenticated.getResponseHeaders().getFirst("X-Echo-Vin")).isEqualTo("VIN1");
        assertThat(authenticated.getResponseHeaders().getFirst("X-Echo-Identity-Source")).isEqualTo("CIAM");

        // ③ 客户端类型不被策略允许：403；声明类型与令牌不符：401
        assertError(client.get().uri("/api/mobile/service/v1/pages/current")
                .header("Authorization", "Bearer " + token("IVI", "VIN1", ""))
                .exchange(), 403, "SGW-403001");
        assertError(client.get().uri("/api/mobile/service/v1/pages/current")
                .header("Authorization", "Bearer " + token("MOBILE", "VIN1", ""))
                .header("X-Client-Type", "IVI")
                .exchange(), 401, "SGW-401001");

        // ④ 无效/过期令牌：401 SGW-401001，绝不降级匿名 200
        assertError(client.get().uri("/api/mobile/service/v1/pages/current")
                .header("Authorization", "Bearer not-a-valid-token")
                .exchange(), 401, "SGW-401001");
        assertError(client.get().uri("/api/mobile/service/v1/pages/current")
                .header("Authorization", "Bearer " + expiredToken())
                .exchange(), 401, "SGW-401001");
    }

    @Test
    @Order(26)
    @DisplayName("能源路由 /api/mobile/energy/** 鉴权与转发 iov-es：401/403/身份头注入/伪造头剔除（CR-008）")
    void energyRouteAuthAndForwardToIovEs() {
        reseed();
        Map<String, Object> seed = jdbcTemplate.queryForMap(
                "SELECT r.priority, r.enabled, r.target_type, r.target_value, r.match_json, r.client_types, "
                        + "r.transform_json, r.auth_policy_code, r.traffic_policy_code, r.canary_policy_code, "
                        + "r.row_version, r.row_valid, r.create_by, p.access_mode, p.allowed_client_types, "
                        + "p.required_scopes, p.required_permissions "
                        + "FROM sgw_route r JOIN sgw_auth_policy p ON p.policy_code = r.auth_policy_code "
                        + "WHERE r.route_code = 'mobile-energy-v1'");
        assertThat(seed.get("priority")).isEqualTo(271);
        assertThat(seed.get("enabled")).isEqualTo(1);
        assertThat(seed.get("target_type")).isEqualTo("SERVICE");
        assertThat(seed.get("target_value")).isEqualTo("iov-es");
        assertThat(Json.tree(String.valueOf(seed.get("match_json"))).get("paths").toString())
                .isEqualTo("[\"/api/mobile/energy/**\"]");
        for (String emptyField : List.of("methods", "hosts", "headers", "queryParams", "clientTypes")) {
            assertThat(Json.tree(String.valueOf(seed.get("match_json"))).get(emptyField).size())
                    .as("match_json.%s 必须为空数组", emptyField).isZero();
        }
        assertThat(seed.get("client_types")).isEqualTo("MOBILE");
        assertThat(seed.get("transform_json")).isNull();
        assertThat(seed.get("auth_policy_code")).isEqualTo("sgw-mobile-user");
        assertThat(seed.get("traffic_policy_code")).isNull();
        assertThat(seed.get("canary_policy_code")).isNull();
        assertThat(seed.get("row_version")).isEqualTo(1);
        assertThat(seed.get("row_valid")).isEqualTo(1);
        assertThat(seed.get("create_by")).isEqualTo("flyway");
        assertThat(seed.get("access_mode")).isEqualTo("AUTHENTICATED");
        assertThat(seed.get("allowed_client_types")).isEqualTo("MOBILE");
        assertThat(seed.get("required_scopes")).isNull();
        assertThat(seed.get("required_permissions")).isNull();

        publishAndWait();
        CompiledSnapshot snapshot = snapshotManager.current();
        RouteMatcher matcher = new RouteMatcher();
        for (String path : List.of("/api/mobile/energy", "/api/mobile/energy/stations/nearby",
                "/api/mobile/energy/stations/region", "/api/mobile/energy/stations/station-001")) {
            Optional<CompiledRoute> matched = matcher.match(snapshot,
                    MockServerHttpRequest.get(path).build());
            assertThat(matched).as("路径 %s 必须命中唯一能源路由", path).isPresent();
            assertThat(matched.get().routeCode()).isEqualTo("mobile-energy-v1");
        }

        // 无令牌：401 SGW-401001 且不转发（上游回显头不存在）
        for (String path : List.of("/api/mobile/energy", "/api/mobile/energy/stations/nearby",
                "/api/mobile/energy/stations/region", "/api/mobile/energy/stations/station-001")) {
            EntityExchangeResult<String> unauthorized = client.get().uri(path)
                    .exchange().expectBody(String.class).returnResult();
            assertThat(unauthorized.getStatus().value()).as(unauthorized.getResponseBody()).isEqualTo(401);
            assertThat(unauthorized.getResponseBody()).contains("SGW-401001");
            assertThat(unauthorized.getResponseHeaders().getFirst("X-Echo-Path"))
                    .as("无令牌不得转发到上游").isNull();
        }

        // 无效/过期令牌：401 SGW-401001，绝不降级
        assertError(client.get().uri("/api/mobile/energy/stations/nearby")
                .header("Authorization", "Bearer not-a-valid-token")
                .exchange(), 401, "SGW-401001");
        assertError(client.get().uri("/api/mobile/energy/stations/nearby")
                .header("Authorization", "Bearer " + expiredToken())
                .exchange(), 401, "SGW-401001");

        // client_type 非 MOBILE：403 SGW-403001
        assertError(client.get().uri("/api/mobile/energy/stations/nearby")
                .header("Authorization", "Bearer " + token("IVI", "VIN1", ""))
                .exchange(), 403, "SGW-403001");

        // 声明头与令牌不符：401 SGW-401001
        assertError(client.get().uri("/api/mobile/energy/stations/nearby")
                .header("Authorization", "Bearer " + token("MOBILE", "VIN1", "vehicle.read"))
                .header("X-Client-Type", "IVI")
                .exchange(), 401, "SGW-401001");
        assertError(client.get().uri("/api/mobile/energy/stations/nearby")
                .header("Authorization", "Bearer " + token("MOBILE", "VIN1", "vehicle.read"))
                .header("X-Client-Id", "forged-client")
                .exchange(), 401, "SGW-401001");

        // 有效 MOBILE 令牌：注入可信身份头、重写客户端元数据、剔除伪造受信头，命中并转发 iov-es
        EntityExchangeResult<String> forwarded = client.get().uri("/api/mobile/energy/stations/nearby")
                .header("Authorization", "Bearer " + token("MOBILE", "VIN1", "vehicle.read"))
                .header("X-Client-Id", "client-1")
                .header("X-Client-Type", "MOBILE")
                .header("X-Device-Id", "forged-device")
                .header("X-User-Id", "forged-user")
                .header("X-Username", "forged-name")
                .header("X-Vin", "FORGED-VIN")
                .header("X-Scope", "forged.scope")
                .header("X-Session-Id", "forged-session")
                .header("X-Internal-Client", "mpt")
                .header("X-Internal-Timestamp", "123")
                .header("X-Internal-Nonce", "nonce")
                .header("X-Internal-Signature", "sig")
                .header("X-Permission", "forged-permission")
                .header("X-Role", "forged-role")
                .header("X-Identity-Source", "DECLARED")
                .exchange().expectBody(String.class).returnResult();
        assertThat(forwarded.getStatus().value()).as(forwarded.getResponseBody()).isEqualTo(200);
        assertThat(forwarded.getResponseBody()).isEqualTo("ok");
        assertThat(forwarded.getResponseHeaders().getFirst("X-Echo-Path"))
                .isEqualTo("/api/mobile/energy/stations/nearby");
        assertThat(forwarded.getResponseHeaders().getFirst("X-Echo-User")).isEqualTo("user-1");
        assertThat(forwarded.getResponseHeaders().getFirst("X-Echo-Session")).isEqualTo("session-1");
        assertThat(forwarded.getResponseHeaders().getFirst("X-Echo-Scope")).isEqualTo("vehicle.read");
        assertThat(forwarded.getResponseHeaders().getFirst("X-Echo-Vin")).isEqualTo("VIN1");
        assertThat(forwarded.getResponseHeaders().getFirst("X-Echo-Client-Id")).isEqualTo("client-1");
        assertThat(forwarded.getResponseHeaders().getFirst("X-Echo-Client-Type")).isEqualTo("MOBILE");
        assertThat(forwarded.getResponseHeaders().getFirst("X-Echo-Device")).isEqualTo("device-1");
        assertThat(forwarded.getResponseHeaders().getFirst("X-Echo-Identity-Source")).isEqualTo("CIAM");
        assertThat(forwarded.getResponseHeaders().getFirst("X-Echo-Username")).isEqualTo("none");
        assertThat(forwarded.getResponseHeaders().getFirst("X-Echo-Internal-Client")).isEqualTo("none");
        assertThat(forwarded.getResponseHeaders().getFirst("X-Echo-Internal-Signature")).isEqualTo("none");
        assertThat(forwarded.getResponseHeaders().getFirst("X-Echo-Permission")).isEqualTo("none");
        assertThat(forwarded.getResponseHeaders().getFirst("X-Echo-Role")).isEqualTo("none");

        // 零段 /api/mobile/energy 亦命中并转发；令牌无 vehicle_id 时不注入 X-Vin
        EntityExchangeResult<String> zeroSegment = client.get().uri("/api/mobile/energy")
                .header("Authorization", "Bearer " + token("MOBILE", null, ""))
                .exchange().expectBody(String.class).returnResult();
        assertThat(zeroSegment.getStatus().value()).as(zeroSegment.getResponseBody()).isEqualTo(200);
        assertThat(zeroSegment.getResponseHeaders().getFirst("X-Echo-Path")).isEqualTo("/api/mobile/energy");
        assertThat(zeroSegment.getResponseHeaders().getFirst("X-Echo-Vin")).isEqualTo("none");
        assertThat(zeroSegment.getResponseHeaders().getFirst("X-Echo-Identity-Source")).isEqualTo("CIAM");
    }

    @Test
    @Order(27)
    @DisplayName("能源路由回滚：后续迁移置 enabled=0 / row_valid=0 并发布后选路 404（CR-008）")
    void energyRouteRollbackAfterDisableAndPublish() {
        reseed();
        publishAndWait();
        assertThat(client.get().uri("/api/mobile/energy/stations/nearby")
                .header("Authorization", "Bearer " + token("MOBILE", "VIN1", ""))
                .exchange().expectBody(String.class).returnResult().getStatus().value()).isEqualTo(200);

        jdbcTemplate.update("UPDATE sgw_route SET enabled = 0, row_valid = 0 WHERE route_code = ?",
                "mobile-energy-v1");
        publishAndWait();
        assertError(client.get().uri("/api/mobile/energy/stations/nearby")
                .header("Authorization", "Bearer " + token("MOBILE", "VIN1", ""))
                .exchange(), 404, "SGW-404001");
        assertThat(countRows("sgw_route")).as("回滚不得 DELETE 路由行").isEqualTo(30);
    }

    @Test
    @Order(28)
    @DisplayName("意见反馈路由 /api/mobile/crm/v1/feedback/** 鉴权与转发 mkt-crm：401/403/身份头/Idempotency-Key 透传（CR-009）")
    void feedbackRouteAuthAndForwardToMktCrm() {
        reseed();
        Map<String, Object> seed = jdbcTemplate.queryForMap(
                "SELECT r.priority, r.enabled, r.target_type, r.target_value, r.match_json, r.client_types, "
                        + "r.transform_json, r.auth_policy_code, r.traffic_policy_code, r.canary_policy_code, "
                        + "r.row_version, r.row_valid, r.create_by, p.access_mode, p.allowed_client_types, "
                        + "p.required_scopes, p.required_permissions "
                        + "FROM sgw_route r JOIN sgw_auth_policy p ON p.policy_code = r.auth_policy_code "
                        + "WHERE r.route_code = 'mobile-crm-feedback-v1'");
        assertThat(seed.get("priority")).isEqualTo(272);
        assertThat(seed.get("enabled")).isEqualTo(1);
        assertThat(seed.get("target_type")).isEqualTo("SERVICE");
        assertThat(seed.get("target_value")).isEqualTo("mkt-crm");
        assertThat(Json.tree(String.valueOf(seed.get("match_json"))).get("paths").toString())
                .isEqualTo("[\"/api/mobile/crm/v1/feedback/**\"]");
        for (String emptyField : List.of("methods", "hosts", "headers", "queryParams", "clientTypes")) {
            assertThat(Json.tree(String.valueOf(seed.get("match_json"))).get(emptyField).size())
                    .as("match_json.%s 必须为空数组", emptyField).isZero();
        }
        assertThat(seed.get("client_types")).isEqualTo("MOBILE");
        assertThat(seed.get("transform_json")).isNull();
        assertThat(seed.get("auth_policy_code")).isEqualTo("sgw-mobile-user");
        assertThat(seed.get("traffic_policy_code")).isNull();
        assertThat(seed.get("canary_policy_code")).isNull();
        assertThat(seed.get("row_version")).isEqualTo(1);
        assertThat(seed.get("row_valid")).isEqualTo(1);
        assertThat(seed.get("create_by")).isEqualTo("flyway");
        assertThat(seed.get("access_mode")).isEqualTo("AUTHENTICATED");
        assertThat(seed.get("allowed_client_types")).isEqualTo("MOBILE");
        assertThat(seed.get("required_scopes")).isNull();
        assertThat(seed.get("required_permissions")).isNull();

        publishAndWait();
        CompiledSnapshot snapshot = snapshotManager.current();
        RouteMatcher matcher = new RouteMatcher();
        List<String> feedbackPaths = List.of(
                "/api/mobile/crm/v1/feedback",
                "/api/mobile/crm/v1/feedback/images/uploads",
                "/api/mobile/crm/v1/feedback/images/uploads/obj-001/complete",
                "/api/mobile/crm/v1/feedback/FB202612290001");
        for (String path : feedbackPaths) {
            Optional<CompiledRoute> matched = matcher.match(snapshot,
                    MockServerHttpRequest.get(path).build());
            assertThat(matched).as("路径 %s 必须命中唯一意见反馈路由", path).isPresent();
            assertThat(matched.get().routeCode()).isEqualTo("mobile-crm-feedback-v1");
        }

        // 无令牌：401 SGW-401001 且不转发（上游回显头不存在）
        for (String path : feedbackPaths) {
            EntityExchangeResult<String> unauthorized = client.get().uri(path)
                    .exchange().expectBody(String.class).returnResult();
            assertThat(unauthorized.getStatus().value()).as(unauthorized.getResponseBody()).isEqualTo(401);
            assertThat(unauthorized.getResponseBody()).contains("SGW-401001");
            assertThat(unauthorized.getResponseHeaders().getFirst("X-Echo-Path"))
                    .as("无令牌不得转发到上游").isNull();
        }

        // 无效/过期令牌：401 SGW-401001，不降级匿名
        assertError(client.get().uri("/api/mobile/crm/v1/feedback")
                .header("Authorization", "Bearer not-a-valid-token")
                .exchange(), 401, "SGW-401001");
        assertError(client.get().uri("/api/mobile/crm/v1/feedback")
                .header("Authorization", "Bearer " + expiredToken())
                .exchange(), 401, "SGW-401001");

        // client_type 非 MOBILE：403 SGW-403001
        assertError(client.get().uri("/api/mobile/crm/v1/feedback/images/uploads")
                .header("Authorization", "Bearer " + token("IVI", "VIN1", ""))
                .exchange(), 403, "SGW-403001");

        // 声明头与令牌不符：401 SGW-401001
        assertError(client.get().uri("/api/mobile/crm/v1/feedback")
                .header("Authorization", "Bearer " + token("MOBILE", "VIN1", ""))
                .header("X-Client-Type", "IVI")
                .exchange(), 401, "SGW-401001");

        // 有效 MOBILE 令牌：注入可信身份头、重写客户端元数据、剔除伪造受信头，路径原样转发 mkt-crm
        EntityExchangeResult<String> forwarded = client.get().uri("/api/mobile/crm/v1/feedback/FB202612290001")
                .header("Authorization", "Bearer " + token("MOBILE", "VIN1", "vehicle.read"))
                .header("X-Client-Id", "client-1")
                .header("X-Client-Type", "MOBILE")
                .header("X-Device-Id", "forged-device")
                .header("X-User-Id", "forged-user")
                .header("X-Username", "forged-name")
                .header("X-Vin", "FORGED-VIN")
                .header("X-Scope", "forged.scope")
                .header("X-Session-Id", "forged-session")
                .header("X-Internal-Client", "mpt")
                .header("X-Internal-Timestamp", "123")
                .header("X-Internal-Nonce", "nonce")
                .header("X-Internal-Signature", "sig")
                .header("X-Permission", "forged-permission")
                .header("X-Role", "forged-role")
                .header("X-Identity-Source", "DECLARED")
                .exchange().expectBody(String.class).returnResult();
        assertThat(forwarded.getStatus().value()).as(forwarded.getResponseBody()).isEqualTo(200);
        assertThat(forwarded.getResponseBody()).isEqualTo("ok");
        assertThat(forwarded.getResponseHeaders().getFirst("X-Echo-Path"))
                .isEqualTo("/api/mobile/crm/v1/feedback/FB202612290001");
        assertThat(forwarded.getResponseHeaders().getFirst("X-Echo-User")).isEqualTo("user-1");
        assertThat(forwarded.getResponseHeaders().getFirst("X-Echo-Session")).isEqualTo("session-1");
        assertThat(forwarded.getResponseHeaders().getFirst("X-Echo-Scope")).isEqualTo("vehicle.read");
        assertThat(forwarded.getResponseHeaders().getFirst("X-Echo-Vin")).isEqualTo("VIN1");
        assertThat(forwarded.getResponseHeaders().getFirst("X-Echo-Client-Id")).isEqualTo("client-1");
        assertThat(forwarded.getResponseHeaders().getFirst("X-Echo-Client-Type")).isEqualTo("MOBILE");
        assertThat(forwarded.getResponseHeaders().getFirst("X-Echo-Device")).isEqualTo("device-1");
        assertThat(forwarded.getResponseHeaders().getFirst("X-Echo-Identity-Source")).isEqualTo("CIAM");
        assertThat(forwarded.getResponseHeaders().getFirst("X-Echo-Username")).isEqualTo("none");
        assertThat(forwarded.getResponseHeaders().getFirst("X-Echo-Internal-Client")).isEqualTo("none");
        assertThat(forwarded.getResponseHeaders().getFirst("X-Echo-Internal-Signature")).isEqualTo("none");
        assertThat(forwarded.getResponseHeaders().getFirst("X-Echo-Permission")).isEqualTo("none");
        assertThat(forwarded.getResponseHeaders().getFirst("X-Echo-Role")).isEqualTo("none");

        // Idempotency-Key 原样透传（POST 创建反馈），路径不重写
        EntityExchangeResult<String> created = client.post().uri("/api/mobile/crm/v1/feedback")
                .contentType(MediaType.APPLICATION_JSON)
                .bodyValue("{\"content\":\"feedback-it\"}")
                .header("Authorization", "Bearer " + token("MOBILE", null, ""))
                .header("Idempotency-Key", "idem-key-001")
                .exchange().expectBody(String.class).returnResult();
        assertThat(created.getStatus().value()).as(created.getResponseBody()).isEqualTo(200);
        assertThat(created.getResponseHeaders().getFirst("X-Echo-Path"))
                .isEqualTo("/api/mobile/crm/v1/feedback");
        assertThat(created.getResponseHeaders().getFirst("X-Echo-Idempotency-Key"))
                .as("Idempotency-Key 必须原样透传给 MKT-CRM").isEqualTo("idem-key-001");
        assertThat(created.getResponseHeaders().getFirst("X-Echo-Vin"))
                .as("令牌无 vehicle_id 时不注入 X-Vin").isEqualTo("none");
        assertThat(created.getResponseHeaders().getFirst("X-Echo-Identity-Source")).isEqualTo("CIAM");
    }

    @Test
    @Order(29)
    @DisplayName("意见反馈路由回滚：后续迁移置 enabled=0 / row_valid=0 并发布后选路 404（CR-009）")
    void feedbackRouteRollbackAfterDisableAndPublish() {
        reseed();
        publishAndWait();
        assertThat(client.get().uri("/api/mobile/crm/v1/feedback/images/uploads")
                .header("Authorization", "Bearer " + token("MOBILE", "VIN1", ""))
                .exchange().expectBody(String.class).returnResult().getStatus().value()).isEqualTo(200);

        jdbcTemplate.update("UPDATE sgw_route SET enabled = 0, row_valid = 0 WHERE route_code = ?",
                "mobile-crm-feedback-v1");
        publishAndWait();
        assertError(client.get().uri("/api/mobile/crm/v1/feedback/images/uploads")
                .header("Authorization", "Bearer " + token("MOBILE", "VIN1", ""))
                .exchange(), 404, "SGW-404001");
        assertThat(countRows("sgw_route")).as("回滚不得 DELETE 路由行").isEqualTo(30);
    }

    @Test
    @Order(35)
    @DisplayName("售后服务网点路由 /api/mobile/service-network/** 鉴权与转发 afs-asc：401/403/身份头/路径不重写（CR-010）")
    void serviceNetworkRouteAuthAndForwardToAfsAsc() {
        reseed();
        Map<String, Object> seed = jdbcTemplate.queryForMap(
                "SELECT r.priority, r.enabled, r.target_type, r.target_value, r.match_json, r.client_types, "
                        + "r.transform_json, r.auth_policy_code, r.traffic_policy_code, r.canary_policy_code, "
                        + "r.row_version, r.row_valid, r.create_by, p.access_mode, p.allowed_client_types, "
                        + "p.required_scopes, p.required_permissions "
                        + "FROM sgw_route r JOIN sgw_auth_policy p ON p.policy_code = r.auth_policy_code "
                        + "WHERE r.route_code = 'mobile-service-network-v1'");
        assertThat(seed.get("priority")).isEqualTo(273);
        assertThat(seed.get("enabled")).isEqualTo(1);
        assertThat(seed.get("target_type")).isEqualTo("SERVICE");
        assertThat(seed.get("target_value")).isEqualTo("afs-asc");
        assertThat(Json.tree(String.valueOf(seed.get("match_json"))).get("paths").toString())
                .isEqualTo("[\"/api/mobile/service-network/**\"]");
        for (String emptyField : List.of("methods", "hosts", "headers", "queryParams", "clientTypes")) {
            assertThat(Json.tree(String.valueOf(seed.get("match_json"))).get(emptyField).size())
                    .as("match_json.%s 必须为空数组", emptyField).isZero();
        }
        assertThat(seed.get("client_types")).isEqualTo("MOBILE");
        assertThat(seed.get("transform_json")).isNull();
        assertThat(seed.get("auth_policy_code")).isEqualTo("sgw-mobile-user");
        assertThat(seed.get("traffic_policy_code")).isNull();
        assertThat(seed.get("canary_policy_code")).isNull();
        assertThat(seed.get("row_version")).isEqualTo(1);
        assertThat(seed.get("row_valid")).isEqualTo(1);
        assertThat(seed.get("create_by")).isEqualTo("flyway");
        assertThat(seed.get("access_mode")).isEqualTo("AUTHENTICATED");
        assertThat(seed.get("allowed_client_types")).isEqualTo("MOBILE");
        assertThat(seed.get("required_scopes")).isNull();
        assertThat(seed.get("required_permissions")).isNull();

        publishAndWait();
        CompiledSnapshot snapshot = snapshotManager.current();
        RouteMatcher matcher = new RouteMatcher();
        List<String> networkPaths = List.of(
                "/api/mobile/service-network/v1/list",
                "/api/mobile/service-network/v1/SHAS01");
        for (String path : networkPaths) {
            Optional<CompiledRoute> matched = matcher.match(snapshot,
                    MockServerHttpRequest.get(path).build());
            assertThat(matched).as("路径 %s 必须命中唯一售后服务网点路由", path).isPresent();
            assertThat(matched.get().routeCode()).isEqualTo("mobile-service-network-v1");
        }

        // 无令牌：401 SGW-401001 且不转发（上游回显头不存在）
        for (String path : networkPaths) {
            EntityExchangeResult<String> unauthorized = client.get().uri(path)
                    .exchange().expectBody(String.class).returnResult();
            assertThat(unauthorized.getStatus().value()).as(unauthorized.getResponseBody()).isEqualTo(401);
            assertThat(unauthorized.getResponseBody()).contains("SGW-401001");
            assertThat(unauthorized.getResponseHeaders().getFirst("X-Echo-Path"))
                    .as("无令牌不得转发到上游").isNull();
        }

        // 无效/过期令牌：401 SGW-401001，不降级匿名
        assertError(client.get().uri("/api/mobile/service-network/v1/list")
                .header("Authorization", "Bearer not-a-valid-token")
                .exchange(), 401, "SGW-401001");
        assertError(client.get().uri("/api/mobile/service-network/v1/list")
                .header("Authorization", "Bearer " + expiredToken())
                .exchange(), 401, "SGW-401001");

        // client_type 非 MOBILE：403 SGW-403001
        assertError(client.get().uri("/api/mobile/service-network/v1/SHAS01")
                .header("Authorization", "Bearer " + token("IVI", "VIN1", ""))
                .exchange(), 403, "SGW-403001");

        // 声明头与令牌不符：401 SGW-401001
        assertError(client.get().uri("/api/mobile/service-network/v1/list")
                .header("Authorization", "Bearer " + token("MOBILE", "VIN1", ""))
                .header("X-Client-Type", "IVI")
                .exchange(), 401, "SGW-401001");

        // 有效 MOBILE 令牌：注入可信身份头、重写客户端元数据、剔除伪造受信头，路径原样转发 afs-asc
        EntityExchangeResult<String> forwarded = client.get().uri("/api/mobile/service-network/v1/list?lng=121.4&lat=31.2")
                .header("Authorization", "Bearer " + token("MOBILE", "VIN1", "vehicle.read"))
                .header("X-Client-Id", "client-1")
                .header("X-Client-Type", "MOBILE")
                .header("X-Device-Id", "forged-device")
                .header("X-User-Id", "forged-user")
                .header("X-Username", "forged-name")
                .header("X-Vin", "FORGED-VIN")
                .header("X-Scope", "forged.scope")
                .header("X-Session-Id", "forged-session")
                .header("X-Internal-Client", "mpt")
                .header("X-Internal-Timestamp", "123")
                .header("X-Internal-Nonce", "nonce")
                .header("X-Internal-Signature", "sig")
                .header("X-Permission", "forged-permission")
                .header("X-Role", "forged-role")
                .header("X-Identity-Source", "DECLARED")
                .exchange().expectBody(String.class).returnResult();
        assertThat(forwarded.getStatus().value()).as(forwarded.getResponseBody()).isEqualTo(200);
        assertThat(forwarded.getResponseBody()).isEqualTo("ok");
        assertThat(forwarded.getResponseHeaders().getFirst("X-Echo-Path"))
                .isEqualTo("/api/mobile/service-network/v1/list");
        assertThat(forwarded.getResponseHeaders().getFirst("X-Echo-User")).isEqualTo("user-1");
        assertThat(forwarded.getResponseHeaders().getFirst("X-Echo-Session")).isEqualTo("session-1");
        assertThat(forwarded.getResponseHeaders().getFirst("X-Echo-Scope")).isEqualTo("vehicle.read");
        assertThat(forwarded.getResponseHeaders().getFirst("X-Echo-Vin")).isEqualTo("VIN1");
        assertThat(forwarded.getResponseHeaders().getFirst("X-Echo-Client-Id")).isEqualTo("client-1");
        assertThat(forwarded.getResponseHeaders().getFirst("X-Echo-Client-Type")).isEqualTo("MOBILE");
        assertThat(forwarded.getResponseHeaders().getFirst("X-Echo-Device")).isEqualTo("device-1");
        assertThat(forwarded.getResponseHeaders().getFirst("X-Echo-Identity-Source")).isEqualTo("CIAM");
        assertThat(forwarded.getResponseHeaders().getFirst("X-Echo-Username")).isEqualTo("none");
        assertThat(forwarded.getResponseHeaders().getFirst("X-Echo-Internal-Client")).isEqualTo("none");
        assertThat(forwarded.getResponseHeaders().getFirst("X-Echo-Internal-Signature")).isEqualTo("none");
        assertThat(forwarded.getResponseHeaders().getFirst("X-Echo-Permission")).isEqualTo("none");
        assertThat(forwarded.getResponseHeaders().getFirst("X-Echo-Role")).isEqualTo("none");

        // 网点详情路径同样原样转发；令牌无 vehicle_id 时不注入 X-Vin
        EntityExchangeResult<String> detail = client.get().uri("/api/mobile/service-network/v1/SHAS01")
                .header("Authorization", "Bearer " + token("MOBILE", null, ""))
                .exchange().expectBody(String.class).returnResult();
        assertThat(detail.getStatus().value()).as(detail.getResponseBody()).isEqualTo(200);
        assertThat(detail.getResponseHeaders().getFirst("X-Echo-Path"))
                .isEqualTo("/api/mobile/service-network/v1/SHAS01");
        assertThat(detail.getResponseHeaders().getFirst("X-Echo-Vin")).isEqualTo("none");
        assertThat(detail.getResponseHeaders().getFirst("X-Echo-Identity-Source")).isEqualTo("CIAM");
    }

    @Test
    @Order(36)
    @DisplayName("售后服务网点路由回滚：后续迁移置 enabled=0 / row_valid=0 并发布后选路 404（CR-010）")
    void serviceNetworkRouteRollbackAfterDisableAndPublish() {
        reseed();
        publishAndWait();
        assertThat(client.get().uri("/api/mobile/service-network/v1/list")
                .header("Authorization", "Bearer " + token("MOBILE", "VIN1", ""))
                .exchange().expectBody(String.class).returnResult().getStatus().value()).isEqualTo(200);

        jdbcTemplate.update("UPDATE sgw_route SET enabled = 0, row_valid = 0 WHERE route_code = ?",
                "mobile-service-network-v1");
        publishAndWait();
        assertError(client.get().uri("/api/mobile/service-network/v1/list")
                .header("Authorization", "Bearer " + token("MOBILE", "VIN1", ""))
                .exchange(), 404, "SGW-404001");
        assertThat(countRows("sgw_route")).as("回滚不得 DELETE 路由行").isEqualTo(30);
    }

    @Test
    @Order(37)
    @DisplayName("App 版本检查路由 /api/mobile/app/version/v1/** 匿名转发 mkt-cms：无令牌/坏令牌、清洗伪造头、声明头与 query 透传（CR-011）")
    void appVersionRouteAnonymousForwardToMktCms() {
        reseed();
        Map<String, Object> seed = jdbcTemplate.queryForMap(
                "SELECT r.priority, r.enabled, r.target_type, r.target_value, r.match_json, r.client_types, "
                        + "r.transform_json, r.auth_policy_code, r.traffic_policy_code, r.canary_policy_code, "
                        + "r.row_version, r.row_valid, r.create_by, p.access_mode, p.allowed_client_types, "
                        + "p.required_scopes, p.required_permissions "
                        + "FROM sgw_route r JOIN sgw_auth_policy p ON p.policy_code = r.auth_policy_code "
                        + "WHERE r.route_code = 'mobile-app-version-v1'");
        assertThat(seed.get("priority")).isEqualTo(274);
        assertThat(seed.get("enabled")).isEqualTo(1);
        assertThat(seed.get("target_type")).isEqualTo("SERVICE");
        assertThat(seed.get("target_value")).isEqualTo("mkt-cms");
        assertThat(Json.tree(String.valueOf(seed.get("match_json"))).get("paths").toString())
                .isEqualTo("[\"/api/mobile/app/version/v1/**\"]");
        for (String emptyField : List.of("methods", "hosts", "headers", "queryParams", "clientTypes")) {
            assertThat(Json.tree(String.valueOf(seed.get("match_json"))).get(emptyField).size())
                    .as("match_json.%s 必须为空数组", emptyField).isZero();
        }
        assertThat(seed.get("client_types")).isNull();
        assertThat(seed.get("transform_json")).isNull();
        assertThat(seed.get("auth_policy_code")).isEqualTo("sgw-anon-mobile-content");
        assertThat(seed.get("traffic_policy_code")).isNull();
        assertThat(seed.get("canary_policy_code")).isNull();
        assertThat(seed.get("row_version")).isEqualTo(1);
        assertThat(seed.get("row_valid")).isEqualTo(1);
        assertThat(seed.get("create_by")).isEqualTo("flyway");
        assertThat(seed.get("access_mode")).isEqualTo("ANONYMOUS");
        assertThat(seed.get("allowed_client_types")).isNull();
        assertThat(seed.get("required_scopes")).isNull();
        assertThat(seed.get("required_permissions")).isNull();

        publishAndWait();
        CompiledSnapshot snapshot = snapshotManager.current();
        RouteMatcher matcher = new RouteMatcher();
        List<String> versionPaths = List.of(
                "/api/mobile/app/version/v1/check",
                "/api/mobile/app/version/v1/anything");
        for (String path : versionPaths) {
            Optional<CompiledRoute> matched = matcher.match(snapshot,
                    MockServerHttpRequest.get(path).build());
            assertThat(matched).as("路径 %s 必须命中唯一 App 版本检查路由", path).isPresent();
            assertThat(matched.get().routeCode()).isEqualTo("mobile-app-version-v1");
        }

        String query = "platform=IOS&channel=APP_STORE&currentVersion=1.2.3&buildNumber=100";
        String checkPath = "/api/mobile/app/version/v1/check";
        // 无令牌：匿名转发 mkt-cms；清洗伪造受信身份头，保留声明型元数据，标记 DECLARED，query 原样透传
        EntityExchangeResult<String> anonymous = client.get().uri(checkPath + "?" + query)
                .header("X-Client-Id", "iphone-capp")
                .header("X-Client-Type", "MOBILE")
                .header("X-Device-Id", "device-declared")
                .header("X-Platform", "IOS")
                .header("X-User-Id", "forged-user")
                .header("X-Username", "forged-name")
                .header("X-Session-Id", "forged-session")
                .header("X-Scope", "forged.scope")
                .header("X-Vin", "FORGED-VIN")
                .header("X-Permission", "forged-permission")
                .header("X-Role", "forged-role")
                .header("X-Internal-Client", "mpt")
                .header("X-Internal-Signature", "sig")
                .header("X-Identity-Source", "CIAM")
                .header("Idempotency-Key", "idem-version-check")
                .exchange().expectBody(String.class).returnResult();
        assertThat(anonymous.getStatus().value()).as(anonymous.getResponseBody()).isEqualTo(200);
        assertThat(anonymous.getResponseBody()).isEqualTo("ok");
        assertThat(anonymous.getResponseHeaders().getFirst("X-Echo-Path")).isEqualTo(checkPath);
        assertThat(anonymous.getResponseHeaders().getFirst("X-Echo-Query")).isEqualTo(query);
        assertThat(anonymous.getResponseHeaders().getFirst("X-Echo-User")).isEqualTo("none");
        assertThat(anonymous.getResponseHeaders().getFirst("X-Echo-Session")).isEqualTo("none");
        assertThat(anonymous.getResponseHeaders().getFirst("X-Echo-Scope")).isEqualTo("none");
        assertThat(anonymous.getResponseHeaders().getFirst("X-Echo-Vin")).isEqualTo("none");
        assertThat(anonymous.getResponseHeaders().getFirst("X-Echo-Username")).isEqualTo("none");
        assertThat(anonymous.getResponseHeaders().getFirst("X-Echo-Permission")).isEqualTo("none");
        assertThat(anonymous.getResponseHeaders().getFirst("X-Echo-Role")).isEqualTo("none");
        assertThat(anonymous.getResponseHeaders().getFirst("X-Echo-Internal-Client")).isEqualTo("none");
        assertThat(anonymous.getResponseHeaders().getFirst("X-Echo-Internal-Signature")).isEqualTo("none");
        assertThat(anonymous.getResponseHeaders().getFirst("X-Echo-Identity-Source")).isEqualTo("DECLARED");
        assertThat(anonymous.getResponseHeaders().getFirst("X-Echo-Client-Id")).isEqualTo("iphone-capp");
        assertThat(anonymous.getResponseHeaders().getFirst("X-Echo-Client-Type")).isEqualTo("MOBILE");
        assertThat(anonymous.getResponseHeaders().getFirst("X-Echo-Device")).isEqualTo("device-declared");
        assertThat(anonymous.getResponseHeaders().getFirst("X-Echo-Idempotency-Key")).isEqualTo("idem-version-check");

        // 无效/过期 Authorization 不因 SGW 校验失败返回 401：ANONYMOUS 不解析令牌，按匿名转发
        for (String authorization : List.of("Bearer not-a-valid-token", "Bearer " + expiredToken())) {
            EntityExchangeResult<String> badToken = client.get().uri(checkPath + "?" + query)
                    .header("Authorization", authorization)
                    .header("X-User-Id", "forged-user")
                    .header("X-Vin", "FORGED-VIN")
                    .exchange().expectBody(String.class).returnResult();
            assertThat(badToken.getStatus().value()).as(badToken.getResponseBody()).isEqualTo(200);
            assertThat(badToken.getResponseHeaders().getFirst("X-Echo-Path")).isEqualTo(checkPath);
            assertThat(badToken.getResponseHeaders().getFirst("X-Echo-Query")).isEqualTo(query);
            assertThat(badToken.getResponseHeaders().getFirst("X-Echo-User")).isEqualTo("none");
            assertThat(badToken.getResponseHeaders().getFirst("X-Echo-Vin")).isEqualTo("none");
            assertThat(badToken.getResponseHeaders().getFirst("X-Echo-Identity-Source")).isEqualTo("DECLARED");
        }
    }

    @Test
    @Order(38)
    @DisplayName("App 版本检查路由回滚：后续迁移置 enabled=0 / row_valid=0 并发布后选路 404（CR-011）")
    void appVersionRouteRollbackAfterDisableAndPublish() {
        reseed();
        publishAndWait();
        String checkPath = "/api/mobile/app/version/v1/check";
        assertThat(client.get().uri(checkPath)
                .exchange().expectBody(String.class).returnResult().getStatus().value()).isEqualTo(200);

        jdbcTemplate.update("UPDATE sgw_route SET enabled = 0, row_valid = 0 WHERE route_code = ?",
                "mobile-app-version-v1");
        publishAndWait();
        assertError(client.get().uri(checkPath).exchange(), 404, "SGW-404001");
        assertThat(countRows("sgw_route")).as("回滚不得 DELETE 路由行").isEqualTo(30);
    }

    @Test
    @Order(0)
    @DisplayName("V3+V4+V6+V7+V8+V9+V10+V11 种子迁移幂等：策略 8 行 / 路由 30 行，重复执行不新增、不覆盖本地修改")
    void seedMigrationIsIdempotent() {
        reseed();
        assertThat(countRows("sgw_auth_policy")).isEqualTo(8);
        assertThat(countRows("sgw_route")).isEqualTo(30);
        assertThat(jdbcTemplate.queryForObject("SELECT COUNT(*) FROM sgw_auth_policy "
                + "WHERE credential_requirement = 'TOKEN'", Integer.class))
                .as("V5 默认值及 V7 显式 TOKEN 必须使全部策略为仅令牌（向后兼容）").isEqualTo(8);

        reseed();
        assertThat(countRows("sgw_auth_policy")).isEqualTo(8);
        assertThat(countRows("sgw_route")).isEqualTo(30);
        assertThat(jdbcTemplate.queryForObject("SELECT COUNT(*) FROM sgw_auth_policy "
                + "WHERE credential_requirement = 'TOKEN'", Integer.class))
                .as("V5 默认值及 V7 显式 TOKEN 必须使全部策略为仅令牌（向后兼容）").isEqualTo(8);

        jdbcTemplate.update("UPDATE sgw_auth_policy SET policy_name = ? WHERE policy_code = ?",
                "本地改名", "sgw-mobile-user");
        reseed();
        assertThat(jdbcTemplate.queryForObject(
                "SELECT policy_name FROM sgw_auth_policy WHERE policy_code = ?", String.class, "sgw-mobile-user"))
                .isEqualTo("本地改名");
    }

    @Test
    @Order(20)
    @DisplayName("App 在用前缀经真实发布快照可达：选路成功且鉴权拒绝为 401 而非 404（TC-003-18）")
    void appPrefixesReachableThroughPublishedSnapshot() {
        reseed();
        publishAndWait();

        CompiledSnapshot snapshot = snapshotManager.current();
        assertThat(snapshot).isNotNull();
        assertThat(snapshot.getRoutes()).hasSize(30);
        RouteMatcher matcher = new RouteMatcher();
        for (SgwAppPathCatalog.AppPrefix prefix : SgwAppPathCatalog.APP_IN_USE_PREFIXES) {
            String probe = probePath(prefix.prefix());
            Optional<CompiledRoute> matched = matcher.match(snapshot, MockServerHttpRequest.get(probe).build());
            assertThat(matched).as("前缀 %s 必须命中 %s", prefix.prefix(), prefix.routeCode()).isPresent();
            assertThat(matched.get().routeCode()).isEqualTo(prefix.routeCode());
            AuthPolicy policy = snapshot.getAuthPolicies()
                    .get(matched.get().getDefinition().getAuthPolicyCode());
            assertThat(policy).isNotNull();
            assertThat(policy.getAccessMode()).isEqualTo(prefix.accessMode());
            if (prefix.accessMode() == AccessMode.AUTHENTICATED) {
                assertError(client.get().uri(probe).exchange(), 401, "SGW-401001");
            }
        }

        // BLK-5：车机认证入口任意 X-Client-Id（含缺失）均可选路，不再是 404
        int status = client.get().uri("/api/ivi/auth/v1/token")
                .header("X-Client-Id", "iphone-capp")
                .exchange().expectBody(String.class).returnResult().getStatus().value();
        assertThat(status).as("登录入口应选路成功（上游无实例时为 503，不得为 404）").isNotEqualTo(404);
    }

    @Test
    @Order(21)
    @DisplayName("未绑定策略的路由在保存与发布两端均被拒绝（SGW-400001，版本号不增加）")
    void routeWithoutPolicyCannotBePublished() {
        String routeCode = "no-policy-" + COUNTER.incrementAndGet();
        Map<String, Object> body = Map.of(
                "routeCode", routeCode,
                "routeName", "缺策略路由",
                "priority", 500,
                "enabled", true,
                "match", Map.of("paths", List.of("/no-policy"), "methods", List.of("GET")),
                "target", Map.of("type", "HTTP", "uri", "http://127.0.0.1:" + upstreamPort + "/echo"));
        // ① 保存入口收紧：缺 authPolicyCode 直接 400
        assertError(signed(HttpMethod.POST, ADMIN_PREFIX + "/routes", body), 400, "SGW-400001");

        // ② 历史/直写数据（绕过保存校验）在发布入口被拦截，且不产生新版本
        jdbcTemplate.update("INSERT INTO sgw_route (route_code, route_name, priority, enabled, match_json, "
                        + "target_type, target_value, row_version, row_valid, create_by) VALUES (?,?,?,?,?,?,?,?,?,?)",
                routeCode, "缺策略路由", 500, true,
                "{\"paths\":[\"/no-policy\"],\"methods\":[\"GET\"],\"hosts\":[],\"headers\":[],"
                        + "\"queryParams\":[],\"clientTypes\":[]}",
                "HTTP", "http://127.0.0.1:" + upstreamPort + "/echo", 1, 1, "it");
        long draftRevision = workspace().get("draftRevision").asLong();
        assertError(signed(HttpMethod.POST, ADMIN_PREFIX + "/config-versions",
                Map.of("draftRevision", draftRevision)), 400, "SGW-400001");
        Integer versions = jdbcTemplate.queryForObject("SELECT COUNT(*) FROM sgw_config_version", Integer.class);
        assertThat(versions).isZero();
    }

    @Test
    @Order(22)
    @DisplayName("未知访问模式返回 400 而非 500（枚举版本错配兜底，D-003-5）")
    void unknownAccessModeIsRejectedAsValidation() {
        assertError(signed(HttpMethod.POST, ADMIN_PREFIX + "/policies/auth", Map.of(
                "policyCode", "future-mode",
                "policyName", "未来模式",
                "accessMode", "FUTURE_MODE",
                "enabled", true)), 400, "SGW-400001");
    }

    @Test
    @Order(23)
    @DisplayName("待发布变更预览：一致只读比较、无写入副作用、并发冲突与快照校验（EDD-SGW-DSN-CR-004）")
    void draftDiffPreview() {
        String authCode = anonymousPolicy();
        String routeCode = "draft-diff-route";
        String addedRouteCode = "draft-diff-added";
        String removedPolicyCode = "draft-diff-removeme";
        createAuthPolicy(removedPolicyCode, List.of(), List.of());
        createRoute(Map.of(
                "routeCode", routeCode,
                "routeName", "待发布变更路由",
                "priority", 100,
                "enabled", true,
                "match", Map.of("paths", List.of("/draft-diff"), "methods", List.of("GET")),
                "target", Map.of("type", "HTTP", "uri", "http://127.0.0.1:" + upstreamPort + "/echo"),
                "authPolicyCode", authCode));

        // 首次发布前：无基准版本，全部有效草稿对象为新增
        JsonNode beforePublish = adminJson(HttpMethod.GET, ADMIN_PREFIX + "/config-versions/draft-diff", null);
        assertThat(beforePublish.get("baseVersionNo").isNull()).isTrue();
        assertThat(beforePublish.get("draftRevision").asLong()).isGreaterThan(0L);
        JsonNode addedRoute = diffItem(beforePublish, "ROUTE", routeCode);
        assertThat(addedRoute.get("changeType").asText()).isEqualTo("ADDED");
        assertThat(addedRoute.get("before").isNull()).isTrue();
        assertThat(addedRoute.get("after").get("routeCode").asText()).isEqualTo(routeCode);
        assertThat(addedRoute.get("fields")).isEmpty();
        assertThat(diffItem(beforePublish, "AUTH_POLICY", removedPolicyCode).get("changeType").asText())
                .isEqualTo("ADDED");
        assertThat(countRows("sgw_config_version")).isZero();
        assertThat(countRows("sgw_publication")).isZero();

        JsonNode publication = publishAndWait();
        long baseVersion = publication.get("targetVersionNo").asLong();
        long staleRevision = workspace().get("draftRevision").asLong();
        int versionsAfterPublish = countRows("sgw_config_version");
        int publicationsAfterPublish = countRows("sgw_publication");
        Long activeVersionNo = snapshotManager.activeVersionNo();

        // 发布后修改路由、新增路由、删除未被引用策略
        JsonNode route = getRoute(routeCode);
        updateRoute(routeCode, Map.of(
                "routeCode", routeCode,
                "routeName", "待发布变更路由",
                "priority", 200,
                "enabled", true,
                "match", Map.of("paths", List.of("/draft-diff-v2"), "methods", List.of("GET")),
                "target", Map.of("type", "HTTP", "uri", "http://127.0.0.1:" + upstreamPort + "/echo"),
                "authPolicyCode", authCode,
                "rowVersion", route.get("rowVersion").asInt()));
        createRoute(Map.of(
                "routeCode", addedRouteCode,
                "routeName", "待发布新增路由",
                "priority", 300,
                "enabled", true,
                "match", Map.of("paths", List.of("/draft-diff-added"), "methods", List.of("GET")),
                "target", Map.of("type", "HTTP", "uri", "http://127.0.0.1:" + upstreamPort + "/echo"),
                "authPolicyCode", authCode));
        adminJson(HttpMethod.DELETE, ADMIN_PREFIX + "/policies/auth/" + removedPolicyCode, null);

        JsonNode preview = adminJson(HttpMethod.GET, ADMIN_PREFIX + "/config-versions/draft-diff", null);
        assertThat(preview.get("baseVersionNo").asLong()).isEqualTo(baseVersion);
        long previewRevision = preview.get("draftRevision").asLong();
        assertThat(previewRevision).isGreaterThan(staleRevision);

        JsonNode modified = diffItem(preview, "ROUTE", routeCode);
        assertThat(modified.get("changeType").asText()).isEqualTo("MODIFIED");
        assertThat(modified.get("before").get("priority").asInt()).isEqualTo(100);
        assertThat(modified.get("after").get("priority").asInt()).isEqualTo(200);
        assertThat(modifiedFields(modified)).contains("/priority", "/match/paths/0");
        JsonNode priorityField = diffField(modified, "/priority");
        assertThat(priorityField.get("beforeValue").asInt()).isEqualTo(100);
        assertThat(priorityField.get("afterValue").asInt()).isEqualTo(200);
        JsonNode removed = diffItem(preview, "AUTH_POLICY", removedPolicyCode);
        assertThat(removed.get("changeType").asText()).isEqualTo("REMOVED");
        assertThat(removed.get("before").get("policyCode").asText()).isEqualTo(removedPolicyCode);
        assertThat(removed.get("after").isNull()).isTrue();
        JsonNode added = diffItem(preview, "ROUTE", addedRouteCode);
        assertThat(added.get("changeType").asText()).isEqualTo("ADDED");
        assertThat(added.get("after").get("routeCode").asText()).isEqualTo(addedRouteCode);

        // 只读预览不产生版本、发布记录、工作区目标版本或实例激活版本变化
        assertThat(countRows("sgw_config_version")).isEqualTo(versionsAfterPublish);
        assertThat(countRows("sgw_publication")).isEqualTo(publicationsAfterPublish);
        assertThat(workspace().get("targetVersionNo").asLong()).isEqualTo(baseVersion);
        assertThat(snapshotManager.activeVersionNo()).isEqualTo(activeVersionNo);
        assertThat(workspace().get("draftRevision").asLong()).isEqualTo(previewRevision);

        // 旧修订号发布返回既有冲突且不新增版本或发布记录
        assertError(signed(HttpMethod.POST, ADMIN_PREFIX + "/config-versions",
                Map.of("draftRevision", staleRevision)), 409, "SGW-409001");
        assertThat(countRows("sgw_config_version")).isEqualTo(versionsAfterPublish);
        assertThat(countRows("sgw_publication")).isEqualTo(publicationsAfterPublish);

        // 使用预览返回的修订号发布成功；发布后待发布差异为空
        JsonNode second = publishAndWait();
        long secondVersion = second.get("targetVersionNo").asLong();
        JsonNode emptyPreview = adminJson(HttpMethod.GET, ADMIN_PREFIX + "/config-versions/draft-diff", null);
        assertThat(emptyPreview.get("baseVersionNo").asLong()).isEqualTo(secondVersion);
        assertThat(emptyPreview.get("items")).isEmpty();

        // 历史版本比较保持兼容并增量携带字段级差异
        JsonNode historyDiff = adminJson(HttpMethod.GET,
                ADMIN_PREFIX + "/config-versions/diff?from=" + baseVersion + "&to=" + secondVersion, null);
        assertThat(historyDiff.get("fromVersionNo").asLong()).isEqualTo(baseVersion);
        assertThat(historyDiff.get("toVersionNo").asLong()).isEqualTo(secondVersion);
        assertThat(diffItem(historyDiff, "ROUTE", routeCode).get("changeType").asText()).isEqualTo("MODIFIED");
        assertThat(modifiedFields(diffItem(historyDiff, "ROUTE", routeCode))).contains("/priority");

        // 基准版本校验和被篡改时拒绝预览
        jdbcTemplate.update("UPDATE sgw_config_version SET checksum = 'tampered' WHERE version_no = ?",
                secondVersion);
        assertError(signed(HttpMethod.GET, ADMIN_PREFIX + "/config-versions/draft-diff", null), 400,
                "SGW-400001");
    }

    /**
     * 测试用匿名策略（EDD-SGW-DSN-CR-003 起路由必须绑定策略）
     */
    private JsonNode diffItem(JsonNode diff, String objectType, String code) {
        for (JsonNode item : diff.get("items")) {
            if (item.get("objectType").asText().equals(objectType) && item.get("code").asText().equals(code)) {
                return item;
            }
        }
        throw new AssertionError("缺少差异项: " + objectType + "/" + code + " in " + diff);
    }

    private List<String> modifiedFields(JsonNode item) {
        List<String> paths = new java.util.ArrayList<>();
        for (JsonNode field : item.get("fields")) {
            paths.add(field.get("path").asText());
        }
        return paths;
    }

    private JsonNode diffField(JsonNode item, String path) {
        for (JsonNode field : item.get("fields")) {
            if (field.get("path").asText().equals(path)) {
                return field;
            }
        }
        throw new AssertionError("缺少字段差异: " + path + " in " + item);
    }

    private String anonymousPolicy() {
        String code = "it-anon";
        if (createdPolicies.add(code)) {
            adminJson(HttpMethod.POST, ADMIN_PREFIX + "/policies/auth", Map.of(
                    "policyCode", code,
                    "policyName", "匿名回显",
                    "accessMode", "ANONYMOUS",
                    "enabled", true));
        }
        return code;
    }

    /**
     * 可选认证策略（EDD-SGW-DSN-CR-006）：路由与策略由管理员手工维护，本用例仅验证类型行为
     */
    private String optionalPolicy() {
        String code = "it-optional";
        if (createdPolicies.add(code)) {
            adminJson(HttpMethod.POST, ADMIN_PREFIX + "/policies/auth", Map.of(
                    "policyCode", code,
                    "policyName", "可选认证回显",
                    "accessMode", "OPTIONAL",
                    "allowedClientTypes", List.of("MOBILE"),
                    "enabled", true));
        }
        return code;
    }

    /**
     * 重新执行 V3 基线 + V4 终审修复种子迁移（已存在行不覆盖，重复执行幂等）
     */
    @Test
    @Order(11)
    @DisplayName("策略列表返回创建/修改审计时间（修复修改时间列为空）")
    void policyListReturnsAuditTimes() {
        reseed();
        JsonNode page = adminJson(HttpMethod.GET, ADMIN_PREFIX + "/policies/auth?page=1&size=10", null);
        JsonNode items = page.get("items");
        assertThat(items).isNotEmpty();
        boolean hasModifyTime = false;
        for (JsonNode item : items) {
            if (item.hasNonNull("modifyTime")) {
                hasModifyTime = true;
            }
        }
        assertThat(hasModifyTime).as("策略列表必须返回 modifyTime").isTrue();
    }

    @Test
    @Order(10)
    @DisplayName("V5 迁移新增 credential_requirement 列（NOT NULL DEFAULT TOKEN）")
    void v5CredentialRequirementColumnExists() {
        Integer columns = jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM information_schema.columns WHERE table_schema = DATABASE() "
                        + "AND table_name = 'sgw_auth_policy' AND column_name = 'credential_requirement' "
                        + "AND is_nullable = 'NO' AND column_default = 'TOKEN'",
                Integer.class);
        assertThat(columns).isEqualTo(1);
    }

    @Test
    @Order(30)
    @DisplayName("仅签名路由：query/body 防篡改、nonce 重放拒绝、签名头与声明元数据不透传（TC-005-1..5）")
    void signatureOnlyRoute() {
        String authCode = createSignaturePolicy("app-sign-policy", "SIGNATURE");
        String routeCode = "app-sign-echo-" + COUNTER.incrementAndGet();
        createRoute(Map.of(
                "routeCode", routeCode,
                "routeName", "签名回显",
                "priority", 100,
                "enabled", true,
                "match", Map.of("paths", List.of("/app-sign-echo"), "methods", List.of("GET", "POST")),
                "target", Map.of("type", "HTTP", "uri", "http://127.0.0.1:" + upstreamPort + "/echo"),
                "authPolicyCode", authCode));
        publishAndWait();

        String uri = "/app-sign-echo?b=2&a=1";
        String timestamp = String.valueOf(System.currentTimeMillis());
        String nonce = UUID.randomUUID().toString();
        String signature = appSignature("GET", uri, "", "it-app", "it-app-secret", timestamp, nonce);
        EntityExchangeResult<String> response = client.get().uri(uri)
                .header("X-App-Id", "it-app")
                .header("X-App-Timestamp", timestamp)
                .header("X-App-Nonce", nonce)
                .header("X-App-Signature", signature)
                .header("X-Client-Id", "declared-client")
                .header("X-Client-Type", "MOBILE")
                .header("X-Device-Id", "declared-device")
                .header("X-Identity-Source", "CIAM")
                .header("X-User-Id", "forged-user")
                .exchange().expectBody(String.class).returnResult();
        assertThat(response.getStatus().value()).as(response.getResponseBody()).isEqualTo(200);
        assertThat(response.getResponseBody()).isEqualTo("ok");
        assertThat(response.getResponseHeaders().getFirst("X-Echo-App-Id")).isEqualTo("none");
        assertThat(response.getResponseHeaders().getFirst("X-Echo-Client-Id")).isEqualTo("none");
        assertThat(response.getResponseHeaders().getFirst("X-Echo-Client-Type")).isEqualTo("none");
        assertThat(response.getResponseHeaders().getFirst("X-Echo-Identity-Source")).isEqualTo("none");
        assertThat(response.getResponseHeaders().getFirst("X-Echo-User")).isEqualTo("none");

        assertError(client.get().uri(uri).exchange(), 401, "SGW-401002");

        assertError(client.get().uri(uri)
                .header("X-App-Id", "unknown-app")
                .header("X-App-Timestamp", String.valueOf(System.currentTimeMillis()))
                .header("X-App-Nonce", UUID.randomUUID().toString())
                .header("X-App-Signature", "any-signature")
                .exchange(), 401, "SGW-401002");

        String tamperedTimestamp = String.valueOf(System.currentTimeMillis());
        String tamperedSignature = appSignature("GET", uri, "", "it-app", "it-app-secret",
                tamperedTimestamp, UUID.randomUUID().toString());
        assertError(client.get().uri("/app-sign-echo?b=3&a=1")
                .header("X-App-Id", "it-app")
                .header("X-App-Timestamp", tamperedTimestamp)
                .header("X-App-Nonce", UUID.randomUUID().toString())
                .header("X-App-Signature", tamperedSignature)
                .exchange(), 401, "SGW-401002");

        assertError(client.get().uri(uri)
                .header("X-App-Id", "it-app")
                .header("X-App-Timestamp", timestamp)
                .header("X-App-Nonce", nonce)
                .header("X-App-Signature", signature)
                .exchange(), 401, "SGW-401002");

        String body = "{\"amount\":100}";
        String bodyTimestamp = String.valueOf(System.currentTimeMillis());
        String bodyNonce = UUID.randomUUID().toString();
        String bodySignature = appSignature("POST", "/app-sign-echo", body, "it-app", "it-app-secret",
                bodyTimestamp, bodyNonce);
        EntityExchangeResult<String> post = client.post().uri("/app-sign-echo")
                .contentType(MediaType.APPLICATION_JSON)
                .bodyValue(body)
                .header("X-App-Id", "it-app")
                .header("X-App-Timestamp", bodyTimestamp)
                .header("X-App-Nonce", bodyNonce)
                .header("X-App-Signature", bodySignature)
                .exchange().expectBody(String.class).returnResult();
        assertThat(post.getStatus().value()).as(post.getResponseBody()).isEqualTo(200);

        assertError(client.post().uri("/app-sign-echo")
                .contentType(MediaType.APPLICATION_JSON)
                .bodyValue("{\"amount\":999}")
                .header("X-App-Id", "it-app")
                .header("X-App-Timestamp", String.valueOf(System.currentTimeMillis()))
                .header("X-App-Nonce", UUID.randomUUID().toString())
                .header("X-App-Signature", bodySignature)
                .exchange(), 401, "SGW-401002");
    }

    @Test
    @Order(31)
    @DisplayName("令牌 + 签名路由：先验签再验令牌，任一失败即拒绝（TC-005-4）")
    void tokenAndSignatureRoute() {
        String authCode = createSignaturePolicy("app-sign-token-policy", "TOKEN_AND_SIGNATURE",
                List.of("MOBILE"));
        String routeCode = "app-sign-token-" + COUNTER.incrementAndGet();
        createRoute(Map.of(
                "routeCode", routeCode,
                "routeName", "令牌加签回显",
                "priority", 100,
                "enabled", true,
                "match", Map.of("paths", List.of("/app-sign-token"), "methods", List.of("GET")),
                "target", Map.of("type", "HTTP", "uri", "http://127.0.0.1:" + upstreamPort + "/echo"),
                "authPolicyCode", authCode));
        publishAndWait();

        String uri = "/app-sign-token?region=cn";
        String timestamp = String.valueOf(System.currentTimeMillis());
        String nonce = UUID.randomUUID().toString();
        String signature = appSignature("GET", uri, "", "it-app", "it-app-secret", timestamp, nonce);
        assertError(client.get().uri(uri)
                .header("X-App-Id", "it-app")
                .header("X-App-Timestamp", timestamp)
                .header("X-App-Nonce", nonce)
                .header("X-App-Signature", signature)
                .exchange(), 401, "SGW-401001");

        assertError(client.get().uri(uri)
                .header("Authorization", "Bearer " + token("MOBILE", null, ""))
                .header("X-App-Id", "it-app")
                .header("X-App-Timestamp", String.valueOf(System.currentTimeMillis()))
                .header("X-App-Nonce", UUID.randomUUID().toString())
                .header("X-App-Signature", "invalid-signature")
                .exchange(), 401, "SGW-401002");

        String okTimestamp = String.valueOf(System.currentTimeMillis());
        String okNonce = UUID.randomUUID().toString();
        String okSignature = appSignature("GET", uri, "", "it-app", "it-app-secret", okTimestamp, okNonce);
        EntityExchangeResult<String> response = client.get().uri(uri)
                .header("Authorization", "Bearer " + token("MOBILE", null, ""))
                .header("X-App-Id", "it-app")
                .header("X-App-Timestamp", okTimestamp)
                .header("X-App-Nonce", okNonce)
                .header("X-App-Signature", okSignature)
                .exchange().expectBody(String.class).returnResult();
        assertThat(response.getStatus().value()).as(response.getResponseBody()).isEqualTo(200);
        assertThat(response.getResponseHeaders().getFirst("X-Echo-User")).isEqualTo("user-1");
        assertThat(response.getResponseHeaders().getFirst("X-Echo-Identity-Source")).isEqualTo("CIAM");
        assertThat(response.getResponseHeaders().getFirst("X-Echo-App-Id")).isEqualTo("none");
    }

    @Test
    @Order(34)
    @DisplayName("Secret 原地轮换：首个使用新 Secret 的请求即通过（对齐 SEC-CIAM 轮换契约）")
    void rotatedSecretAcceptedOnFirstRequest() {
        String authCode = createSignaturePolicy("app-sign-rotate-policy", "SIGNATURE");
        String routeCode = "app-sign-rotate-" + COUNTER.incrementAndGet();
        createRoute(Map.of(
                "routeCode", routeCode,
                "routeName", "轮换回显",
                "priority", 100,
                "enabled", true,
                "match", Map.of("paths", List.of("/app-sign-rotate"), "methods", List.of("GET")),
                "target", Map.of("type", "HTTP", "uri", "http://127.0.0.1:" + upstreamPort + "/echo"),
                "authPolicyCode", authCode));
        publishAndWait();

        String appId = "it-app-rotate";
        String oldSecret = "it-app-rotate-old";
        String newSecret = "it-app-rotate-new";
        String warmTimestamp = String.valueOf(System.currentTimeMillis());
        String warmNonce = UUID.randomUUID().toString();
        String warmSignature = appSignature("GET", "/app-sign-rotate", "", appId, oldSecret,
                warmTimestamp, warmNonce);
        int warmStatus = client.get().uri("/app-sign-rotate")
                .header("X-App-Id", appId)
                .header("X-App-Timestamp", warmTimestamp)
                .header("X-App-Nonce", warmNonce)
                .header("X-App-Signature", warmSignature)
                .exchange().expectBody(String.class).returnResult().getStatus().value();
        assertThat(warmStatus).isEqualTo(200);

        try {
            APP_KEYS.put(appId, newSecret);
            String timestamp = String.valueOf(System.currentTimeMillis());
            String nonce = UUID.randomUUID().toString();
            String signature = appSignature("GET", "/app-sign-rotate", "", appId, newSecret, timestamp, nonce);
            int status = client.get().uri("/app-sign-rotate")
                    .header("X-App-Id", appId)
                    .header("X-App-Timestamp", timestamp)
                    .header("X-App-Nonce", nonce)
                    .header("X-App-Signature", signature)
                    .exchange().expectBody(String.class).returnResult().getStatus().value();
            assertThat(status).as("轮换后首个请求必须通过（失配主动刷新）").isEqualTo(200);
        } finally {
            APP_KEYS.put(appId, oldSecret);
        }
    }

    @Test
    @Order(32)
    @DisplayName("AppId 吊销在刷新周期内生效（TC-005-7）")
    void revokedAppIdRejectedAfterRefresh() {
        String authCode = createSignaturePolicy("app-sign-revoke-policy", "SIGNATURE");
        String routeCode = "app-sign-revoke-" + COUNTER.incrementAndGet();
        createRoute(Map.of(
                "routeCode", routeCode,
                "routeName", "吊销回显",
                "priority", 100,
                "enabled", true,
                "match", Map.of("paths", List.of("/app-sign-revoke"), "methods", List.of("GET")),
                "target", Map.of("type", "HTTP", "uri", "http://127.0.0.1:" + upstreamPort + "/echo"),
                "authPolicyCode", authCode));
        publishAndWait();

        String secret = "it-app-revoke-secret";
        String warmTimestamp = String.valueOf(System.currentTimeMillis());
        String warmNonce = UUID.randomUUID().toString();
        String warmSignature = appSignature("GET", "/app-sign-revoke", "", "it-app-revoke", secret,
                warmTimestamp, warmNonce);
        int warmStatus = client.get().uri("/app-sign-revoke")
                .header("X-App-Id", "it-app-revoke")
                .header("X-App-Timestamp", warmTimestamp)
                .header("X-App-Nonce", warmNonce)
                .header("X-App-Signature", warmSignature)
                .exchange().expectBody(String.class).returnResult().getStatus().value();
        assertThat(warmStatus).isEqualTo(200);

        try {
            APP_KEYS.remove("it-app-revoke");
            boolean rejected = false;
            for (int i = 0; i < 40; i++) {
                String timestamp = String.valueOf(System.currentTimeMillis());
                String nonce = UUID.randomUUID().toString();
                String signature = appSignature("GET", "/app-sign-revoke", "", "it-app-revoke", secret,
                        timestamp, nonce);
                int status = client.get().uri("/app-sign-revoke")
                        .header("X-App-Id", "it-app-revoke")
                        .header("X-App-Timestamp", timestamp)
                        .header("X-App-Nonce", nonce)
                        .header("X-App-Signature", signature)
                        .exchange().expectBody(String.class).returnResult().getStatus().value();
                if (status == 401) {
                    rejected = true;
                    break;
                }
                sleep(200);
            }
            assertThat(rejected).as("吊销后缓存刷新必须拒绝该 AppId").isTrue();
        } finally {
            APP_KEYS.put("it-app-revoke", secret);
        }
    }

    @Test
    @Order(33)
    @DisplayName("凭据要求契约：默认 TOKEN、非法组合 400、未知取值 400（TC-005-6/8）")
    void credentialRequirementValidation() {
        JsonNode defaultPolicy = adminJson(HttpMethod.POST, ADMIN_PREFIX + "/policies/auth", Map.of(
                "policyCode", "app-default-token-" + COUNTER.incrementAndGet(),
                "policyName", "默认仅令牌",
                "accessMode", "AUTHENTICATED",
                "allowedClientTypes", List.of("MOBILE"),
                "enabled", true));
        assertThat(defaultPolicy.get("credentialRequirement").asText()).isEqualTo("TOKEN");

        assertError(signed(HttpMethod.POST, ADMIN_PREFIX + "/policies/auth", Map.of(
                "policyCode", "app-anon-sign-" + COUNTER.incrementAndGet(),
                "policyName", "匿名加签",
                "accessMode", "ANONYMOUS",
                "credentialRequirement", "SIGNATURE",
                "enabled", true)), 400, "SGW-400001");

        assertError(signed(HttpMethod.POST, ADMIN_PREFIX + "/policies/auth", Map.of(
                "policyCode", "app-sign-scope-" + COUNTER.incrementAndGet(),
                "policyName", "仅签名带权限",
                "accessMode", "AUTHENTICATED",
                "credentialRequirement", "SIGNATURE",
                "requiredScopes", List.of("mobile.pay"),
                "enabled", true)), 400, "SGW-400001");

        assertError(signed(HttpMethod.POST, ADMIN_PREFIX + "/policies/auth", Map.of(
                "policyCode", "app-future-" + COUNTER.incrementAndGet(),
                "policyName", "未知凭据",
                "accessMode", "AUTHENTICATED",
                "credentialRequirement", "FUTURE_REQUIREMENT",
                "enabled", true)), 400, "SGW-400001");
    }

    private void reseed() {
        for (String script : List.of(migrationScript(SeedSql.ROUTE_FILE), migrationScript(SeedSql.V4_ROUTE_FILE),
                migrationScript(SeedSql.V6_ROUTE_FILE), migrationScript(SeedSql.V7_ROUTE_FILE),
                migrationScript(SeedSql.V8_ROUTE_FILE), migrationScript(SeedSql.V9_ROUTE_FILE),
                migrationScript(SeedSql.V10_ROUTE_FILE), migrationScript(SeedSql.V11_ROUTE_FILE))) {
            for (String statement : script.split(";")) {
                if (statement.contains("INSERT INTO")) {
                    jdbcTemplate.execute(statement);
                }
            }
        }
    }

    private String migrationScript(String resource) {
        try (InputStream stream = SgwFoundationIT.class.getClassLoader().getResourceAsStream(resource)) {
            if (stream == null) {
                throw new IllegalStateException("未找到迁移脚本: " + resource);
            }
            return new String(stream.readAllBytes(), StandardCharsets.UTF_8);
        } catch (IOException e) {
            throw new IllegalStateException("读取迁移脚本失败: " + resource, e);
        }
    }

    private int countRows(String table) {
        Integer count = jdbcTemplate.queryForObject("SELECT COUNT(*) FROM " + table, Integer.class);
        return count == null ? 0 : count;
    }

    private String probePath(String prefix) {
        return prefix.endsWith("/**") ? prefix.substring(0, prefix.length() - 3) + "/probe" : prefix;
    }

    private String createSignaturePolicy(String code, String requirement) {
        return createSignaturePolicy(code, requirement, List.of());
    }

    private String createSignaturePolicy(String code, String requirement, List<String> clientTypes) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("policyCode", code);
        body.put("policyName", "签名策略-" + code);
        body.put("accessMode", "AUTHENTICATED");
        body.put("credentialRequirement", requirement);
        body.put("allowedClientTypes", clientTypes);
        body.put("requiredScopes", List.of());
        body.put("requiredPermissions", List.of());
        body.put("enabled", true);
        adminJson(HttpMethod.POST, ADMIN_PREFIX + "/policies/auth", body);
        return code;
    }

    private String appSignature(String method, String uri, String body, String appId, String secret,
                                String timestamp, String nonce) {
        URI target = URI.create(uri);
        String canonical = method + "\n" + target.getRawPath() + "\n" + canonicalQuery(target.getRawQuery()) + "\n"
                + Json.sha256(body == null ? "" : body) + "\n" + timestamp + "\n" + nonce + "\n" + appId;
        return InternalHmacVerifier.hmacSha256Hex(secret, canonical);
    }

    private String canonicalQuery(String rawQuery) {
        if (rawQuery == null || rawQuery.isEmpty()) {
            return "";
        }
        List<String[]> pairs = new java.util.ArrayList<>();
        for (String segment : rawQuery.split("&", -1)) {
            if (segment.isEmpty()) {
                continue;
            }
            int separator = segment.indexOf('=');
            pairs.add(separator < 0
                    ? new String[]{segment, ""}
                    : new String[]{segment.substring(0, separator), segment.substring(separator + 1)});
        }
        pairs.sort(java.util.Comparator.comparing((String[] pair) -> pair[0]).thenComparing(pair -> pair[1]));
        return pairs.stream().map(pair -> pair[0] + "=" + pair[1])
                .collect(java.util.stream.Collectors.joining("&"));
    }

    private String createAuthPolicy(String code, List<String> scopes, List<String> permissions) {
        adminJson(HttpMethod.POST, ADMIN_PREFIX + "/policies/auth", Map.of(
                "policyCode", code,
                "policyName", "策略-" + code,
                "accessMode", "AUTHENTICATED",
                "allowedClientTypes", List.of("MOBILE", "IVI"),
                "requiredScopes", scopes,
                "requiredPermissions", permissions,
                "enabled", true));
        return code;
    }

    private String createTrafficPolicy(String code, int connectTimeout, int responseTimeout,
                                       List<Map<String, Object>> rateLimits, Map<String, Object> retry) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("policyCode", code);
        body.put("policyName", "流量-" + code);
        body.put("connectTimeoutMillis", connectTimeout);
        body.put("responseTimeoutMillis", responseTimeout);
        body.put("rateLimits", rateLimits);
        body.put("enabled", true);
        if (retry != null) {
            body.put("retry", retry);
        }
        adminJson(HttpMethod.POST, ADMIN_PREFIX + "/policies/traffic", body);
        return code;
    }

    private void createRoute(Map<String, Object> body) {
        adminJson(HttpMethod.POST, ADMIN_PREFIX + "/routes", body);
    }

    private void updateRoute(String routeCode, Map<String, Object> body) {
        adminJson(HttpMethod.PUT, ADMIN_PREFIX + "/routes/" + routeCode, body);
    }

    private JsonNode getRoute(String routeCode) {
        return adminJson(HttpMethod.GET, ADMIN_PREFIX + "/routes/" + routeCode, null);
    }

    private JsonNode workspace() {
        return adminJson(HttpMethod.GET, ADMIN_PREFIX + "/workspace", null);
    }

    private JsonNode publishAndWait() {
        long draftRevision = workspace().get("draftRevision").asLong();
        JsonNode publication = adminJson(HttpMethod.POST, ADMIN_PREFIX + "/config-versions",
                Map.of("draftRevision", draftRevision));
        String publicationId = publication.get("publicationId").asText();
        long targetVersion = publication.get("targetVersionNo").asLong();
        JsonNode latest = publication;
        for (int i = 0; i < 50; i++) {
            latest = adminJson(HttpMethod.GET, ADMIN_PREFIX + "/publications/" + publicationId, null);
            if (latest.get("status").asText().equals("SUCCEEDED")
                    && Long.valueOf(targetVersion).equals(snapshotManager.activeVersionNo())) {
                break;
            }
            sleep(100);
        }
        assertThat(latest.get("status").asText()).as(latest.toString()).isEqualTo("SUCCEEDED");
        return latest;
    }

    private JsonNode waitPublication(String publicationId) {
        JsonNode latest = null;
        for (int i = 0; i < 50; i++) {
            latest = adminJson(HttpMethod.GET, ADMIN_PREFIX + "/publications/" + publicationId, null);
            if (latest.get("status").asText().equals("SUCCEEDED")) {
                break;
            }
            sleep(100);
        }
        return latest;
    }

    private void assertError(WebTestClient.ResponseSpec response, int status, String code) {
        EntityExchangeResult<String> result = response.expectBody(String.class).returnResult();
        assertThat(result.getStatus().value()).as(result.getResponseBody()).isEqualTo(status);
        assertThat(result.getResponseBody()).contains(code);
        assertThat(result.getResponseHeaders().getFirst("X-Request-Id")).isNotBlank();
    }

    private JsonNode adminJson(HttpMethod method, String path, Object body) {
        EntityExchangeResult<String> result = signed(method, path, body)
                .expectBody(String.class).returnResult();
        assertThat(result.getStatus().value())
                .as("管理接口响应: %s %s -> %s", method, path, result.getResponseBody())
                .isEqualTo(200);
        return Json.tree(result.getResponseBody()).get("data");
    }

    private WebTestClient.ResponseSpec signed(HttpMethod method, String path, Object body) {
        String json = body == null ? "" : Json.write(body);
        String timestamp = String.valueOf(System.currentTimeMillis());
        String nonce = UUID.randomUUID().toString();
        String canonicalPath = path.contains("?") ? path.substring(0, path.indexOf('?')) : path;
        String signature = sign(method.name(), canonicalPath, json, timestamp, nonce);
        WebTestClient.RequestBodySpec spec = client.method(method).uri(path)
                .contentType(MediaType.APPLICATION_JSON)
                .header("X-Internal-Client", "mpt")
                .header("X-Internal-Timestamp", timestamp)
                .header("X-Internal-Nonce", nonce)
                .header("X-Internal-Signature", signature)
                .header("X-Internal-Actor", "it-admin");
        if (body == null) {
            return spec.exchange();
        }
        return spec.bodyValue(json).exchange();
    }

    private String sign(String method, String path, String body, String timestamp, String nonce) {
        String canonical = method + "\n" + path + "\n" + Json.sha256(body) + "\n"
                + timestamp + "\n" + nonce + "\nmpt";
        return InternalHmacVerifier.hmacSha256Hex(SECRET, canonical);
    }

    private String expiredToken() {
        Map<String, Object> claims = new LinkedHashMap<>();
        claims.put("sub", "user-1");
        claims.put("client_id", "client-1");
        claims.put("client_type", "MOBILE");
        claims.put("device_id", "device-1");
        claims.put("session_id", "session-1");
        claims.put("scope", "");
        return Jwts.builder()
                .header().keyId("it-kid").and()
                .claims(claims)
                .issuer(ISSUER)
                .issuedAt(new Date(System.currentTimeMillis() - 1_200_000))
                .expiration(new Date(System.currentTimeMillis() - 600_000))
                .signWith(keyPair.getPrivate(), Jwts.SIG.RS256)
                .compact();
    }

    private String token(String clientType, String vehicleId, String scope) {
        Map<String, Object> claims = new LinkedHashMap<>();
        claims.put("sub", "user-1");
        claims.put("client_id", "client-1");
        claims.put("client_type", clientType);
        claims.put("device_id", "device-1");
        claims.put("session_id", "session-1");
        claims.put("scope", scope);
        if (vehicleId != null) {
            claims.put("vehicle_id", vehicleId);
        }
        return Jwts.builder()
                .header().keyId("it-kid").and()
                .claims(claims)
                .issuer(ISSUER)
                .issuedAt(new Date())
                .expiration(new Date(System.currentTimeMillis() + 600_000))
                .signWith(keyPair.getPrivate(), Jwts.SIG.RS256)
                .compact();
    }

    private static void sleep(long millis) {
        try {
            Thread.sleep(millis);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    @AfterAll
    static void dropTestDatabase() throws Exception {
        try (java.sql.Connection connection = java.sql.DriverManager.getConnection(
                "jdbc:mysql://" + InfrastructureCondition.MYSQL_HOST + ":" + InfrastructureCondition.MYSQL_PORT
                        + "/?allowPublicKeyRetrieval=true&useSSL=false", "root",
                "9jpHx:G9NBM@Wst");
             java.sql.Statement statement = connection.createStatement()) {
            statement.execute("DROP DATABASE IF EXISTS db_sgw_it");
        }
    }

    private static void createDatabase() throws Exception {
        try (java.sql.Connection connection = java.sql.DriverManager.getConnection(
                "jdbc:mysql://" + InfrastructureCondition.MYSQL_HOST + ":" + InfrastructureCondition.MYSQL_PORT
                        + "/?allowPublicKeyRetrieval=true&useSSL=false", "root",
                "9jpHx:G9NBM@Wst");
             java.sql.Statement statement = connection.createStatement()) {
            statement.execute("DROP DATABASE IF EXISTS db_sgw_it");
            statement.execute("CREATE DATABASE db_sgw_it DEFAULT CHARSET utf8mb4");
        }
    }

    private static void startUpstream() {
        upstream = HttpServer.create()
                .port(0)
                .handle((request, response) -> {
                    String path = request.uri().split("\\?")[0];
                    String query = request.uri().contains("?")
                            ? request.uri().substring(request.uri().indexOf('?') + 1) : "none";
                    String user = request.requestHeaders().get("X-User-Id", "none");
                    String vin = request.requestHeaders().get("X-Vin", "none");
                    String scope = request.requestHeaders().get("X-Scope", "none");
                    String device = request.requestHeaders().get("X-Device-Id", "none");
                    String clientId = request.requestHeaders().get("X-Client-Id", "none");
                    String clientType = request.requestHeaders().get("X-Client-Type", "none");
                    String identitySource = request.requestHeaders().get("X-Identity-Source", "none");
                    String appId = request.requestHeaders().get("X-App-Id", "none");
                    String session = request.requestHeaders().get("X-Session-Id", "none");
                    String username = request.requestHeaders().get("X-Username", "none");
                    String internalClient = request.requestHeaders().get("X-Internal-Client", "none");
                    String internalSignature = request.requestHeaders().get("X-Internal-Signature", "none");
                    String permission = request.requestHeaders().get("X-Permission", "none");
                    String role = request.requestHeaders().get("X-Role", "none");
                    String idempotencyKey = request.requestHeaders().get("Idempotency-Key", "none");
                    response.header("X-Echo-User", user);
                    response.header("X-Echo-Vin", vin);
                    response.header("X-Echo-Scope", scope);
                    response.header("X-Echo-Device", device);
                    response.header("X-Echo-Client-Id", clientId);
                    response.header("X-Echo-Client-Type", clientType);
                    response.header("X-Echo-Identity-Source", identitySource);
                    response.header("X-Echo-App-Id", appId);
                    response.header("X-Echo-Path", path);
                    response.header("X-Echo-Session", session);
                    response.header("X-Echo-Username", username);
                    response.header("X-Echo-Internal-Client", internalClient);
                    response.header("X-Echo-Internal-Signature", internalSignature);
                    response.header("X-Echo-Permission", permission);
                    response.header("X-Echo-Role", role);
                    response.header("X-Echo-Idempotency-Key", idempotencyKey);
                    response.header("X-Echo-Query", query);
                    if (path.startsWith("/slow")) {
                        return response.sendString(Mono.delay(Duration.ofSeconds(2)).map(ignored -> "slow")).then();
                    }
                    if (path.startsWith("/fail")) {
                        return response.status(500).sendString(Mono.just("fail")).then();
                    }
                    if (path.startsWith("/v1/")) {
                        return response.sendString(Mono.just("v1")).then();
                    }
                    if (path.startsWith("/v2/")) {
                        return response.sendString(Mono.just("v2")).then();
                    }
                    return response.sendString(Mono.just("ok")).then();
                })
                .bindNow();
        upstreamPort = upstream.port();
    }

    private static void startAppKeys() {
        APP_KEYS.put("it-app", "it-app-secret");
        APP_KEYS.put("it-app-revoke", "it-app-revoke-secret");
        APP_KEYS.put("it-app-rotate", "it-app-rotate-old");
        appKeys = HttpServer.create()
                .port(0)
                .handle((request, response) -> {
                    String path = request.uri().split("\\?")[0];
                    String prefix = "/api/service/app-key/v1/";
                    if (!path.startsWith(prefix) || !path.endsWith("/secret")) {
                        return response.status(404).sendString(Mono.just("{}")).then();
                    }
                    String appId = path.substring(prefix.length(), path.length() - "/secret".length());
                    String secret = APP_KEYS.get(appId);
                    if (secret == null) {
                        // SEC-CIAM 机器面业务错误：HTTP 422 + {code,message}（701337 不存在）
                        return response.status(422)
                                .header("Content-Type", MediaType.APPLICATION_JSON_VALUE)
                                .sendString(Mono.just("{\"code\":\"701337\",\"message\":\"AppId 不存在\"}"))
                                .then();
                    }
                    String body = Json.write(Map.of(
                            "appId", appId, "secret", secret, "status", "ACTIVE", "secretVersion", 1));
                    return response.header("Content-Type", MediaType.APPLICATION_JSON_VALUE)
                            .sendString(Mono.just(body)).then();
                })
                .bindNow();
        appKeysPort = appKeys.port();
    }

    private static void startJwks() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        keyPair = generator.generateKeyPair();
        RSAPublicKey publicKey = (RSAPublicKey) keyPair.getPublic();
        String body = Json.write(Map.of("keys", List.of(Map.of(
                "kty", "RSA",
                "kid", "it-kid",
                "alg", "RS256",
                "n", base64Url(publicKey.getModulus()),
                "e", base64Url(publicKey.getPublicExponent())))));
        jwks = HttpServer.create()
                .port(0)
                .handle((request, response) -> response
                        .header("Content-Type", MediaType.APPLICATION_JSON_VALUE)
                        .sendString(Mono.just(body)))
                .bindNow();
        jwksPort = jwks.port();
    }

    private static String base64Url(BigInteger value) {
        byte[] bytes = value.toByteArray();
        if (bytes.length > 1 && bytes[0] == 0) {
            bytes = Arrays.copyOfRange(bytes, 1, bytes.length);
        }
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

}
