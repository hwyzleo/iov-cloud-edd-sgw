package net.hwyz.iov.cloud.edd.sgw.domain;

import net.hwyz.iov.cloud.edd.sgw.api.enums.AccessMode;
import net.hwyz.iov.cloud.edd.sgw.domain.catalog.SgwAppPathCatalog;
import net.hwyz.iov.cloud.edd.sgw.domain.model.RouteDefinition;
import net.hwyz.iov.cloud.edd.sgw.domain.model.RouteMatch;
import net.hwyz.iov.cloud.edd.sgw.domain.model.SgwConfiguration;
import net.hwyz.iov.cloud.edd.sgw.infrastructure.gateway.CompiledRoute;
import net.hwyz.iov.cloud.edd.sgw.infrastructure.gateway.RouteMatcher;
import net.hwyz.iov.cloud.edd.sgw.infrastructure.gateway.SnapshotCompiler;
import net.hwyz.iov.cloud.edd.sgw.support.AppPathScanner;
import net.hwyz.iov.cloud.edd.sgw.support.SeedSql;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.mock.http.server.reactive.MockServerHttpRequest;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * iOS App 在用路径同源门禁（EDD-SGW-DSN-CR-003 §19.2.6 TC-003-16 / TC-003-17；终审修复 B-2）。
 * <p>
 * 清单（{@link SgwAppPathCatalog}）、App 代码（{@code Data/Http/API/*.swift} + {@code AvatarRemoteAPI.swift} +
 * {@code VehicleBindingService.swift}）与全量种子三者同源：
 * <p>
 * iOS main 已合入、但网关侧由后续 SGW CR 登记的业务域列在 {@link #PENDING_GATEWAY_PREFIXES}，
 * 仅豁免这些已声明域；任何其他新增未登记调用仍立即失败。
 * <ul>
 *     <li>App 新增任何经 SGW 的调用（不限 {@code /api/} 前缀）→ 门禁立即失败；</li>
 *     <li>V4 中删掉任一清单前缀 → {@link #gateCatchesDeletedPrefix()} 立即失败（证明门禁有效）；</li>
 *     <li>车控类前缀不得匿名（{@link #vehicleControlRoutesMustNotBeAnonymous()}）。</li>
 * </ul>
 * 源文件缺失时测试失败（禁止 Skip/Assume）。
 *
 * @author hwyz_leo
 */
class SgwAppPathCatalogTest {

    /**
     * iOS main 已合入、但当前网关种子尚未登记的域（由各自后续 SGW CR 负责）；
     * 仅这些前缀豁免「App 在用路径 ⊆ 清单」门禁，其他任何未登记路径仍立即失败。
     * <ul>
     *     <li>{@code /api/mobile/activity/v1/**}：IOS-APP-DSN-CR-027 活动详情；</li>
     *     <li>{@code /api/mobile/crm/v1/test-drive/**}：IOS-APP-DSN-CR-043 预约试驾。</li>
     * </ul>
     */
    private static final List<String> PENDING_GATEWAY_PREFIXES = List.of(
            "/api/mobile/activity/v1/**",
            "/api/mobile/crm/v1/test-drive/**");

    @Test
    @DisplayName("TC-003-16：App 在用路径（API 域全量端点）⊆ 清单，且每个清单前缀在种子中唯一覆盖")
    void appPathsCoveredBySeed() throws IOException {
        Set<String> fromApp = appPaths();
        Set<String> declared = SgwAppPathCatalog.APP_IN_USE_PREFIXES.stream()
                .map(SgwAppPathCatalog.AppPrefix::prefix)
                .collect(Collectors.toCollection(LinkedHashSet::new));

        Set<String> blocking = AppPathScanner.uncovered(fromApp, SgwAppPathCatalog.APP_IN_USE_PREFIXES).stream()
                .filter(path -> PENDING_GATEWAY_PREFIXES.stream()
                        .noneMatch(pending -> AppPathScanner.matchesPrefix(path, pending)))
                .collect(Collectors.toCollection(LinkedHashSet::new));
        assertThat(blocking)
                .as("App 在用路径必须被清单覆盖（终审 B-2：缺失即门禁失败）：全部调用点=%s", fromApp)
                .isEmpty();
        assertThat(declared).as("清单多出的前缀仅允许裁决强制项: %s", SgwAppPathCatalog.FORCED_PREFIXES)
                .allSatisfy(prefix -> assertThat(hasCallSite(fromApp, prefix)
                        || SgwAppPathCatalog.FORCED_PREFIXES.contains(prefix))
                        .as("清单前缀 %s 既无 App 调用点也不在 FORCED_PREFIXES 内", prefix).isTrue());

        List<CompiledRoute> seeded = seedRoutes();
        for (SgwAppPathCatalog.AppPrefix declaredPrefix : SgwAppPathCatalog.APP_IN_USE_PREFIXES) {
            String probe = probePath(declaredPrefix.prefix());
            List<String> matched = seeded.stream()
                    .filter(route -> matches(route, probe))
                    .map(CompiledRoute::routeCode)
                    .toList();
            assertThat(matched).as("前缀 %s（探针 %s）必须由唯一一条种子路由覆盖", declaredPrefix.prefix(), probe)
                    .containsExactly(declaredPrefix.routeCode());

            SeedSql.SeedRoute seed = SeedSql.allRoutes().stream()
                    .filter(route -> route.routeCode().equals(declaredPrefix.routeCode()))
                    .findFirst().orElseThrow(() -> new AssertionError(
                            "种子缺少路由 " + declaredPrefix.routeCode()));
            assertThat(seed.targetService()).isEqualTo(declaredPrefix.targetService());
            assertThat(seed.authPolicyCode()).as("路由 %s 必须引用认证策略", seed.routeCode()).isNotBlank();
        }
    }

    @Test
    @DisplayName("TC-003-16b：门禁扫描必须覆盖终审 B-2 漏检路径与新版业务域入口")
    void gateCoversPreviouslyMissingPaths() throws IOException {
        Set<String> fromApp = appPaths();
        assertThat(fromApp).contains(
                "/mp/account/qrcode", "/mp/account/action/modifyNickname",
                "/api/mobile/account/v1/profile",
                "/api/mobile/account/v1/profile/avatar/upload",
                "/api/mobile/account/v1/profile/avatar/complete",
                "/api/mobile/saleModel/v1", "/api/mobile/vso/v1/order",
                "/api/mobile/activation/v1/binding",
                "/api/mobile/explore/v1/channels",
                "/api/mobile/mall/v1",
                "/api/mobile/remote-operation/v1",
                "/api/mobile/message/v1",
                "/api/mobile/comm/v1",
                "/api/mobile/points/v1",
                "/api/mobile/vehicleBody/v1/resolve",
                "/api/mobile/service/v1/pages/current",
                "/api/mobile/energy/v1/stations/nearby",
                "/api/mobile/crm/v1/feedback",
                "/api/mobile/crm/v1/feedback/images/uploads",
                "/api/mobile/crm/v1/feedback/images",
                "/api/mobile/service-network/v1/list",
                "/api/mobile/service-network/v1",
                "/api/mobile/app/version/v1",
                "/api/mobile/app/version/v1/check");
        assertThat(SgwAppPathCatalog.APP_IN_USE_PREFIXES)
                .as("能源服务前缀必须登记且目标为 iov-es")
                .anySatisfy(prefix -> {
                    assertThat(prefix.prefix()).isEqualTo("/api/mobile/energy/**");
                    assertThat(prefix.routeCode()).isEqualTo("mobile-energy-v1");
                    assertThat(prefix.accessMode()).isEqualTo(AccessMode.AUTHENTICATED);
                    assertThat(prefix.targetService()).isEqualTo("iov-es");
                    assertThat(prefix.vehicleControl()).isFalse();
                });
        // 旧版车控入口已从 App 移除（IOV-TSP-DSN-CR-023 改用 remote-operation），
        // /account/mp/account/** 为 V4 历史入口（IOS-APP-DSN-CR-036 改用 /api/mobile/account/v1/profile），
        // 但网关必须继续登记，避免旧客户端升级前 404；清单以 FORCED_PREFIXES 显式豁免调用点门禁。
        assertThat(SgwAppPathCatalog.FORCED_PREFIXES).contains(
                "/unlockVehicle", "/lockVehicle", "/setWindow", "/setTrunk", "/mp/rvc/**",
                "/account/mp/account/**");
        assertThat(SgwAppPathCatalog.APP_IN_USE_PREFIXES)
                .as("新版远程车辆操作必须登记为已认证")
                .anySatisfy(prefix -> {
                    assertThat(prefix.prefix()).isEqualTo("/api/mobile/remote-operation/v1/**");
                    assertThat(prefix.accessMode()).isEqualTo(AccessMode.AUTHENTICATED);
                });
    }

    @Test
    @DisplayName("TC-003-19：门禁能捕获「故意删除的路径」（V4 删前缀 / App 加未登记调用）")
    void gateCatchesDeletedPrefix() {
        Set<String> fromApp = Set.of("/unlockVehicle", "/mp/rvc/cmd", "/api/mobile/account/v1/profile");
        List<SgwAppPathCatalog.AppPrefix> withoutVehicleControl = SgwAppPathCatalog.APP_IN_USE_PREFIXES.stream()
                .filter(prefix -> !prefix.vehicleControl())
                .toList();
        assertThat(AppPathScanner.uncovered(fromApp, withoutVehicleControl))
                .as("删掉车控前缀后门禁必须失败")
                .containsExactlyInAnyOrder("/unlockVehicle", "/mp/rvc/cmd");
        assertThat(AppPathScanner.uncovered(fromApp, SgwAppPathCatalog.APP_IN_USE_PREFIXES)).isEmpty();

        Set<String> withNewCall = Set.of("/newVehicleCmd", "/api/mobile/account/v1/profile");
        assertThat(AppPathScanner.uncovered(withNewCall, SgwAppPathCatalog.APP_IN_USE_PREFIXES))
                .as("App 新增未登记调用时门禁必须失败")
                .containsExactly("/newVehicleCmd");
    }

    @Test
    @DisplayName("TC-003-19b：扫描器能解析常量封装的路径，且不误收路径碎片")
    void scannerResolvesConstantsAndIgnoresFragments() {
        String avatar = """
                self.networkManager.requestPost(
                    path: self.baseURL() + Self.uploadPath,
                    parameters: parameters)
                self.networkManager.requestPost(
                    path: self.baseURL() + Self.completePath(uploadId: uploadId),
                    parameters: [:])

                static let uploadPath = "/api/mobile/account/v1/profile/avatar/upload"

                static func completePath(uploadId: String) -> String {
                    return "/api/mobile/account/v1/profile/avatar/\\(uploadId)/complete"
                }
                """;
        String tsp = """
                TspManager.requestPost(path: "/unlockVehicle", parameters: [:])
                TspManager.requestGet(path: "/api/mobile/saleModel/v1/" + saleCode + "/featureCodeRanges", parameters: [:])
                NetworkManager.shared.requestPost(path: AppGlobalState.shared.tspUrl + "/api/mobile/auth/v1/sms/send", parameters: parameters)
                """;
        String service = """
                enum ServiceEnergyEndpoint: APIEndpoint {
                    var path: String {
                        return ServiceAPI.energyBasePath + "/stations/nearby"
                    }
                }
                struct ServiceAPI {
                    static let serviceBasePath = "/api/mobile/service/v1"
                    static let energyBasePath = "/api/mobile/energy"
                }
                """;
        String explore = """
                enum ExploreEndpoint: APIEndpoint {
                    var path: String {
                        return "/api/mobile/explore/v1/articles/\\(APIPath.encodeExploreComponent(articleId))/revisions/\\(APIPath.encodeExploreComponent(revisionId))"
                    }
                }
                """;
        Set<String> paths = AppPathScanner.scan(avatar, tsp, service, explore);
        assertThat(paths).contains(
                "/api/mobile/account/v1/profile/avatar/upload",
                "/api/mobile/account/v1/profile/avatar/complete",
                "/unlockVehicle",
                "/api/mobile/saleModel/v1",
                "/api/mobile/auth/v1/sms/send",
                "/api/mobile/energy/stations/nearby",
                "/api/mobile/energy",
                "/api/mobile/explore/v1/articles/revisions");
        assertThat(paths).as("路径碎片不得被当作调用点").doesNotContain("/featureCodeRanges");
        assertThat(paths).as("嵌套插值不得残留动态括号（fail-closed）")
                .noneMatch(path -> path.contains(")"));
        assertThat(AppPathScanner.unresolvedPathReferences(avatar)).isEmpty();
        assertThat(AppPathScanner.unresolvedPathReferences(service)).isEmpty();
        assertThat(AppPathScanner.unresolvedPathReferences(
                "requestPost(path: self.baseURL() + Self.mysteryPath, parameters: [:])"))
                .as("无法解析的路径来源必须被暴露，避免静默漏检")
                .containsExactly("mysteryPath");
        assertThat(AppPathScanner.unresolvedPathReferences(
                "let path = UnknownAPI.mysteryBasePath + \"/stations/nearby\""))
                .as("未定义的 BasePath 常量必须被暴露")
                .containsExactly("mysteryBasePath");
    }

    @Test
    @DisplayName("TC-006-INV-1：车控/敏感前缀严禁 OPTIONAL，内容型前缀允许")
    void optionalModeForbiddenOnVehicleControlAndSensitivePrefixes() {
        SgwAppPathCatalog.APP_IN_USE_PREFIXES.stream()
                .filter(SgwAppPathCatalog.AppPrefix::vehicleControl)
                .forEach(prefix -> {
                    assertThat(prefix.accessMode()).as("车控前缀 %s 不得为 OPTIONAL", prefix.prefix())
                            .isNotEqualTo(AccessMode.OPTIONAL);
                    assertThat(SgwAppPathCatalog.optionalAllowed(prefix.prefix()))
                            .as("车控前缀 %s 必须被 OPTIONAL 禁用清单覆盖", prefix.prefix()).isFalse();
                });

        for (String sensitive : List.of("/api/service/sgw/v1/**", "/api/mobile/auth/v1/**",
                "/api/mobile/account/v1/**", "/api/vehicle/activation/v1/**",
                "/api/mobile/remote-operation/v1/**", "/api/mobile/points/v1/**")) {
            assertThat(SgwAppPathCatalog.optionalAllowed(sensitive))
                    .as("敏感前缀 %s 严禁 OPTIONAL", sensitive).isFalse();
        }

        for (String content : List.of("/api/mobile/comm/v1/**", "/api/mobile/explore/v1/**",
                "/api/mobile/mall/v1/**", "/api/mobile/vehicleBody/v1/**", "/api/mobile/activity/v1/**",
                "/api/mobile/service/v1/**")) {
            assertThat(SgwAppPathCatalog.optionalAllowed(content))
                    .as("内容型前缀 %s 允许 OPTIONAL", content).isTrue();
        }
    }

    @Test
    @DisplayName("TC-003-20：车控路由严禁 ANONYMOUS（显式断言策略为 AUTHENTICATED + MOBILE + 权限点/scope）")
    void vehicleControlRoutesMustNotBeAnonymous() {
        List<SgwAppPathCatalog.AppPrefix> vehicleControl = SgwAppPathCatalog.APP_IN_USE_PREFIXES.stream()
                .filter(SgwAppPathCatalog.AppPrefix::vehicleControl)
                .toList();
        assertThat(vehicleControl).as("车控前缀必须显式登记").isNotEmpty();

        for (SgwAppPathCatalog.AppPrefix prefix : vehicleControl) {
            assertThat(prefix.accessMode()).as("车控前缀 %s 期望访问模式", prefix.prefix())
                    .isEqualTo(AccessMode.AUTHENTICATED);
            assertThat(prefix.accessMode()).as("车控前缀 %s 严禁匿名", prefix.prefix())
                    .isNotEqualTo(AccessMode.ANONYMOUS);

            SeedSql.SeedRoute route = SeedSql.allRoutes().stream()
                    .filter(item -> item.routeCode().equals(prefix.routeCode()))
                    .findFirst().orElseThrow(() -> new AssertionError("车控种子路由缺失: " + prefix.routeCode()));
            SeedSql.SeedPolicy policy = SeedSql.allPolicies().stream()
                    .filter(item -> item.policyCode().equals(route.authPolicyCode()))
                    .findFirst().orElseThrow(() -> new AssertionError(
                            "车控路由 " + route.routeCode() + " 引用的策略缺失: " + route.authPolicyCode()));

            assertThat(policy.accessMode()).as("车控路由 %s 的策略访问模式", route.routeCode())
                    .isEqualTo(AccessMode.AUTHENTICATED.name());
            assertThat(policy.accessMode()).as("车控路由 %s 严禁 ANONYMOUS", route.routeCode())
                    .isNotEqualTo(AccessMode.ANONYMOUS.name());
            assertThat(policy.allowedClientTypes()).as("车控路由 %s 必须限定客户端类型", route.routeCode())
                    .isNotBlank();
            assertThat(policy.allowedClientTypes().toUpperCase(Locale.ROOT))
                    .as("车控路由 %s 必须允许 MOBILE", route.routeCode()).contains("MOBILE");
            assertThat(policy.requiredScopes()).as("车控路由 %s 必须登记必要 scope", route.routeCode())
                    .isNotBlank();
            assertThat(policy.requiredPermissions()).as("车控路由 %s 必须登记必要权限点", route.routeCode())
                    .isNotBlank();
        }
    }

    @Test
    @DisplayName("TC-003-17：精确/零段语义（** 覆盖无尾段，精确路径不扩面）")
    void pathPatternSemantics() {
        List<CompiledRoute> seeded = seedRoutes();
        assertThat(matches(seeded, "/api/mobile/saleModel/v1"))
                .as("/api/mobile/saleModel/v1/** 必须覆盖无尾段的精确路径")
                .containsExactly("mobile-sale-model-v1");
        assertThat(matches(seeded, "/api/mobile/saleModel/v1/quote"))
                .containsExactly("mobile-sale-model-v1");
        assertThat(matches(seeded, "/api/mobile/v1/risk")).containsExactly("mobile-risk-v1");
        assertThat(matches(seeded, "/api/mobile/v1/risk/events"))
                .as("精确路径不得扩面到子路径")
                .isEmpty();
        assertThat(matches(seeded, "/api/mobile/unknown/v1/x")).isEmpty();
        assertThat(matches(seeded, "/unlockVehicle")).containsExactly("mobile-vehicle-unlock");
        assertThat(matches(seeded, "/unlockVehicle/extra"))
                .as("车控精确路径不得扩面到子路径")
                .isEmpty();
        assertThat(matches(seeded, "/mp/rvc")).containsExactly("mobile-rvc-v1");
        assertThat(matches(seeded, "/mp/rvc/cmd")).containsExactly("mobile-rvc-v1");
        assertThat(matches(seeded, "/mp/rvcx/cmd")).as("前缀必须按段边界匹配").isEmpty();
    }

    @Test
    @DisplayName("CR-008：能源前缀已登记且零段/子路径均命中唯一路由 mobile-energy-v1")
    void energyPrefixRegisteredAndMatched() {
        assertThat(SgwAppPathCatalog.APP_IN_USE_PREFIXES)
                .filteredOn(prefix -> prefix.prefix().equals("/api/mobile/energy/**"))
                .singleElement()
                .satisfies(prefix -> {
                    assertThat(prefix.routeCode()).isEqualTo("mobile-energy-v1");
                    assertThat(prefix.accessMode()).isEqualTo(AccessMode.AUTHENTICATED);
                    assertThat(prefix.targetService()).isEqualTo("iov-es");
                    assertThat(prefix.vehicleControl()).isFalse();
                });
        List<CompiledRoute> seeded = seedRoutes();
        assertThat(matches(seeded, "/api/mobile/energy"))
                .as("零段 /api/mobile/energy 必须命中能源路由")
                .containsExactly("mobile-energy-v1");
        assertThat(matches(seeded, "/api/mobile/energy/stations/nearby"))
                .containsExactly("mobile-energy-v1");
        assertThat(matches(seeded, "/api/mobile/energy/stations/region"))
                .containsExactly("mobile-energy-v1");
        assertThat(matches(seeded, "/api/mobile/energy/stations/0123456789abcdef"))
                .containsExactly("mobile-energy-v1");
        assertThat(matches(seeded, "/api/mobile/energyx/stations/nearby"))
                .as("能源前缀必须按段边界匹配，不得扩面到 energyx")
                .isEmpty();
    }

    @Test
    @DisplayName("CR-009：反馈前缀已登记且零段/图片上传/详情均命中唯一路由 mobile-crm-feedback-v1")
    void feedbackPrefixRegisteredAndMatched() {
        assertThat(SgwAppPathCatalog.APP_IN_USE_PREFIXES)
                .filteredOn(prefix -> prefix.prefix().equals("/api/mobile/crm/v1/feedback/**"))
                .singleElement()
                .satisfies(prefix -> {
                    assertThat(prefix.routeCode()).isEqualTo("mobile-crm-feedback-v1");
                    assertThat(prefix.accessMode()).isEqualTo(AccessMode.AUTHENTICATED);
                    assertThat(prefix.targetService()).isEqualTo("mkt-crm");
                    assertThat(prefix.vehicleControl()).isFalse();
                });
        assertThat(SgwAppPathCatalog.FORCED_PREFIXES).contains("/api/mobile/crm/v1/feedback/**");
        assertThat(PENDING_GATEWAY_PREFIXES).contains("/api/mobile/activity/v1/**",
                "/api/mobile/crm/v1/test-drive/**");
        SeedSql.SeedRoute seed = SeedSql.allRoutes().stream()
                .filter(route -> route.routeCode().equals("mobile-crm-feedback-v1"))
                .findFirst().orElseThrow(() -> new AssertionError("种子缺少路由 mobile-crm-feedback-v1"));
        assertThat(seed.targetService()).isEqualTo("mkt-crm");
        assertThat(seed.authPolicyCode()).isNotBlank();

        List<CompiledRoute> seeded = seedRoutes();
        assertThat(matches(seeded, "/api/mobile/crm/v1/feedback"))
                .as("零段 /api/mobile/crm/v1/feedback 必须命中反馈路由")
                .containsExactly("mobile-crm-feedback-v1");
        assertThat(matches(seeded, "/api/mobile/crm/v1/feedback/images/uploads"))
                .containsExactly("mobile-crm-feedback-v1");
        assertThat(matches(seeded, "/api/mobile/crm/v1/feedback/FB202612290001"))
                .containsExactly("mobile-crm-feedback-v1");
        assertThat(matches(seeded, "/api/mobile/crm/v1/feedbackx/images/uploads"))
                .as("反馈前缀必须按段边界匹配，不得扩面到 feedbackx")
                .isEmpty();
    }

    @Test
    @DisplayName("CR-010：售后服务网点前缀已登记且 list/详情路径均命中唯一路由 mobile-service-network-v1")
    void serviceNetworkPrefixRegisteredAndMatched() {
        assertThat(SgwAppPathCatalog.APP_IN_USE_PREFIXES)
                .filteredOn(prefix -> prefix.prefix().equals("/api/mobile/service-network/**"))
                .singleElement()
                .satisfies(prefix -> {
                    assertThat(prefix.routeCode()).isEqualTo("mobile-service-network-v1");
                    assertThat(prefix.accessMode()).isEqualTo(AccessMode.AUTHENTICATED);
                    assertThat(prefix.targetService()).isEqualTo("afs-asc");
                    assertThat(prefix.vehicleControl()).isFalse();
                });
        assertThat(SgwAppPathCatalog.FORCED_PREFIXES)
                .as("iOS AfterSalesAPI.swift 已合入，售后网点前缀应凭真实调用点通过门禁，不再保留 FORCED 豁免")
                .doesNotContain("/api/mobile/service-network/**");
        SeedSql.SeedRoute seed = SeedSql.allRoutes().stream()
                .filter(route -> route.routeCode().equals("mobile-service-network-v1"))
                .findFirst().orElseThrow(() -> new AssertionError("种子缺少路由 mobile-service-network-v1"));
        assertThat(seed.targetService()).isEqualTo("afs-asc");
        assertThat(seed.authPolicyCode()).isNotBlank();
        assertThat(seed.paths()).containsExactly("/api/mobile/service-network/**");

        List<CompiledRoute> seeded = seedRoutes();
        assertThat(matches(seeded, "/api/mobile/service-network/v1/list"))
                .as("附近网点列表路径必须命中售后服务网点路由")
                .containsExactly("mobile-service-network-v1");
        assertThat(matches(seeded, "/api/mobile/service-network/v1/SHAS01"))
                .as("网点详情路径必须命中售后服务网点路由")
                .containsExactly("mobile-service-network-v1");
        assertThat(matches(seeded, "/api/mobile/service-network/v1/list/extra"))
                .containsExactly("mobile-service-network-v1");
        assertThat(matches(seeded, "/api/mobile/service-networkx/v1/list"))
                .as("服务网点前缀必须按段边界匹配，不得扩面到 service-networkx")
                .isEmpty();
        assertThat(matches(seeded, "/api/mobile/energy/v1/stations/nearby"))
                .as("其他前缀不得误命中售后网点路由")
                .containsExactly("mobile-energy-v1");
    }

    @Test
    @DisplayName("CR-011：App 版本检查前缀已登记且 /check 与子路径均命中唯一路由 mobile-app-version-v1")
    void appVersionPrefixRegisteredAndMatched() {
        assertThat(SgwAppPathCatalog.APP_IN_USE_PREFIXES)
                .filteredOn(prefix -> prefix.prefix().equals("/api/mobile/app/version/v1/**"))
                .singleElement()
                .satisfies(prefix -> {
                    assertThat(prefix.routeCode()).isEqualTo("mobile-app-version-v1");
                    assertThat(prefix.accessMode()).isEqualTo(AccessMode.ANONYMOUS);
                    assertThat(prefix.targetService()).isEqualTo("mkt-cms");
                    assertThat(prefix.vehicleControl()).isFalse();
                });
        assertThat(SgwAppPathCatalog.FORCED_PREFIXES)
                .as("iOS AppVersionAPI.swift 与 SGW 同批落地，版本检查前缀不得保留 FORCED 临时豁免")
                .doesNotContain("/api/mobile/app/version/v1/**");
        assertThat(SgwAppPathCatalog.optionalAllowed("/api/mobile/app/version/v1/**"))
                .as("匿名版本检查路由不使用 OPTIONAL，且不在可选认证禁用清单内")
                .isTrue();
        SeedSql.SeedRoute seed = SeedSql.allRoutes().stream()
                .filter(route -> route.routeCode().equals("mobile-app-version-v1"))
                .findFirst().orElseThrow(() -> new AssertionError("种子缺少路由 mobile-app-version-v1"));
        assertThat(seed.targetService()).isEqualTo("mkt-cms");
        assertThat(seed.authPolicyCode()).isEqualTo("sgw-anon-mobile-content");
        assertThat(seed.paths()).containsExactly("/api/mobile/app/version/v1/**");

        List<CompiledRoute> seeded = seedRoutes();
        assertThat(matches(seeded, "/api/mobile/app/version/v1/check"))
                .as("/api/mobile/app/version/v1/check 必须命中版本检查路由")
                .containsExactly("mobile-app-version-v1");
        assertThat(matches(seeded, "/api/mobile/app/version/v1/check/"))
                .containsExactly("mobile-app-version-v1");
        assertThat(matches(seeded, "/api/mobile/app/version/v1/anything"))
                .containsExactly("mobile-app-version-v1");
        assertThat(matches(seeded, "/api/mobile/app/version/v1x"))
                .as("版本检查前缀必须按段边界匹配，不得扩面到 v1x")
                .isEmpty();
        assertThat(matches(seeded, "/api/mobile/service/v1/pages/current"))
                .as("既有服务页路由不得与版本检查路由串扰")
                .containsExactly("mobile-service-v1");
        assertThat(matches(seeded, "/api/mobile/explore/v1/channels"))
                .as("既有探索路由不得与版本检查路由串扰")
                .containsExactly("mobile-explore-v1");
        assertThat(SgwAppPathCatalog.APP_IN_USE_PREFIXES)
                .extracting(SgwAppPathCatalog.AppPrefix::prefix)
                .as("管理面 /api/mpt/** 不属于 SGW 数据面目录")
                .noneMatch(prefix -> prefix.startsWith("/api/mpt"));
    }

    @Test
    @DisplayName("CR-010：AfterSalesAPI.swift 已纳入扫描源，list 与详情路径均解析并被售后网点前缀覆盖")
    void afterSalesPathsScannedAndCoveredByCatalog() throws IOException {
        assertThat(AppPathScanner.IOS_SOURCES).contains("mp/ios/iov-mp-ios-app/iov/iov/Data/Http/API/AfterSalesAPI.swift");
        Path source = AppPathScanner.locate("mp/ios/iov-mp-ios-app/iov/iov/Data/Http/API/AfterSalesAPI.swift");
        Set<String> scanned = AppPathScanner.scanFiles(List.of(source));
        assertThat(scanned)
                .as("AfterSalesAPI.swift 必须解析出附近列表与详情路径")
                .contains("/api/mobile/service-network/v1/list", "/api/mobile/service-network/v1");
        assertThat(AppPathScanner.unresolvedPathReferences(Files.readString(source, StandardCharsets.UTF_8)))
                .as("AfterSalesAPI.swift 不得存在未解析的路径常量")
                .isEmpty();
        assertThat(AppPathScanner.uncovered(scanned, SgwAppPathCatalog.APP_IN_USE_PREFIXES))
                .as("AfterSalesAPI.swift 的全部路径必须被清单覆盖")
                .isEmpty();
        assertThat(scanned).contains("/api/mobile/service-network/v1/list");
    }

    @Test
    @DisplayName("CR-011：AppVersionAPI.swift 已纳入扫描源，/check 与基础路径均解析并被版本检查前缀覆盖")
    void appVersionPathsScannedAndCoveredByCatalog() throws IOException {
        String relative = "mp/ios/iov-mp-ios-app/iov/iov/Data/Http/API/AppVersionAPI.swift";
        assertThat(AppPathScanner.IOS_SOURCES).contains(relative);
        Path source = AppPathScanner.locate(relative);
        Set<String> scanned = AppPathScanner.scanFiles(List.of(source));
        assertThat(scanned)
                .as("AppVersionAPI.swift 必须精确解析出基础路径与 /check 路径，不得存在隐藏路径")
                .containsExactlyInAnyOrder("/api/mobile/app/version/v1", "/api/mobile/app/version/v1/check");
        assertThat(AppPathScanner.unresolvedPathReferences(Files.readString(source, StandardCharsets.UTF_8)))
                .as("AppVersionAPI.swift 不得存在未解析的路径常量")
                .isEmpty();
        assertThat(AppPathScanner.uncovered(scanned, SgwAppPathCatalog.APP_IN_USE_PREFIXES))
                .as("AppVersionAPI.swift 的全部路径必须被清单覆盖")
                .isEmpty();
        assertThat(scanned).allSatisfy(path -> assertThat(AppPathScanner.covering(
                path, SgwAppPathCatalog.APP_IN_USE_PREFIXES))
                .as("路径 %s 必须唯一命中版本检查前缀", path)
                .singleElement()
                .satisfies(prefix -> assertThat(prefix.routeCode()).isEqualTo("mobile-app-version-v1")));
        assertThat(SgwAppPathCatalog.FORCED_PREFIXES)
                .as("AppVersionAPI.swift 已纳入扫描源，版本检查前缀不得保留 FORCED 豁免")
                .doesNotContain("/api/mobile/app/version/v1/**");
    }

    @Test
    @DisplayName("反向门禁：清单中每个前缀都能在种子中命中期望路由编码")
    void declaredPrefixesAreReachable() {
        List<CompiledRoute> seeded = seedRoutes();
        SgwAppPathCatalog.APP_IN_USE_PREFIXES.forEach(prefix ->
                assertThat(matches(seeded, probePath(prefix.prefix())))
                        .as("前缀 %s 必须命中 %s", prefix.prefix(), prefix.routeCode())
                        .contains(prefix.routeCode()));
    }

    private Set<String> appPaths() throws IOException {
        List<Path> sources = new ArrayList<>();
        for (String relative : AppPathScanner.IOS_SOURCES) {
            sources.add(AppPathScanner.locate(relative));
        }
        return AppPathScanner.scanFiles(sources);
    }

    private boolean hasCallSite(Set<String> paths, String prefix) {
        return paths.stream().anyMatch(path -> AppPathScanner.matchesPrefix(path, prefix));
    }

    private String probePath(String prefix) {
        return prefix.endsWith("/**") ? prefix.substring(0, prefix.length() - 3) + "/probe" : prefix;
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
        Optional<CompiledRoute> matched = matcher.match(
                new net.hwyz.iov.cloud.edd.sgw.infrastructure.gateway.CompiledSnapshot(
                        1L, "seed", SgwConfiguration.builder().build(), routes, java.time.Instant.now()),
                MockServerHttpRequest.get(path).build());
        return matched.map(route -> List.of(route.routeCode())).orElseGet(List::of);
    }

    private boolean matches(CompiledRoute route, String path) {
        RouteMatcher matcher = new RouteMatcher();
        return matcher.match(new net.hwyz.iov.cloud.edd.sgw.infrastructure.gateway.CompiledSnapshot(
                        1L, "seed", SgwConfiguration.builder().build(), List.of(route), java.time.Instant.now()),
                MockServerHttpRequest.get(path).build()).isPresent();
    }

}
