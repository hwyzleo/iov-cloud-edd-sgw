package net.hwyz.iov.cloud.edd.sgw.domain.catalog;

import net.hwyz.iov.cloud.edd.sgw.api.enums.AccessMode;

import java.util.List;

/**
 * iOS App 在用路径前缀清单（EDD-SGW-DSN-CR-003 §19.2 BLK-6；终审修复 B-2）。
 * <p>
 * 唯一事实源：本清单与 {@code V3__sgw_route_baseline.sql} / {@code V4__sgw_app_route_coverage.sql}
 * 种子、以及 App 侧三个真实发起点同源：
 * <ul>
 *     <li>{@code mp/ios/iov-mp-ios-app/iov/iov/Data/Http/API/*.swift}（按域拆分的全部 API 端点，EDD-SGW-DSN-CR-008 起）；</li>
 *     <li>{@code mp/ios/iov-mp-ios-app/iov/iov/Domain/Avatar/AvatarRemoteAPI.swift}（头像上传，路径在常量中）；</li>
 *     <li>{@code mp/ios/iov-mp-ios-app/iov/iov/Module/Vehicle/Service/VehicleBindingService.swift}（绑定编排，路径经 API 域客户端）。</li>
 * </ul>
 * App 新增任何经 SGW 的调用（不限 {@code /api/} 前缀）→ 同源门禁测试立即失败
 * → 必须同步更新本清单与新增迁移（V3 发布后不可改，符合 RD-003-1）。
 * <p>
 * 终审 B-2 教训：早期版本只登记 6 条 {@code /api/mobile/**}，而 App 实际还在用
 * {@code /unlockVehicle}、{@code /lockVehicle}、{@code /setWindow}、{@code /setTrunk}、
 * {@code /mp/rvc/**}、{@code /mp/account/**}、{@code /account/mp/account/**}，
 * 导致这些调用未被任何路由覆盖（404）且绕开认证策略。本清单已补齐。
 *
 * @author hwyz_leo
 */
public final class SgwAppPathCatalog {

    /**
     * 裁决强制登记、但当前 App 无调用点的前缀（豁免「清单项必须有调用点」的反向门禁，其他多出项即失败）
     */
    public static final List<String> FORCED_PREFIXES = List.of(
            "/api/mobile/v1/risk",
            // 旧版 App 仍在用的车控入口（IOV-TSP-DSN-CR-023 新版改用 /api/mobile/remote-operation/v1）；
            // 保留下发能力，避免旧客户端升级前 404。
            "/unlockVehicle", "/lockVehicle", "/setWindow", "/setTrunk", "/mp/rvc/**",
            // V4 历史账号信息入口（IOS-APP-DSN-CR-036 已改用 /api/mobile/account/v1/profile）；
            // 保留旧客户端兼容路由，直到确认无旧版在线。
            "/account/mp/account/**",
            // 商城 App 以常量 mallBasePath + "/xxx" 拼接，扫描器只能看到基路径；
            // 公开商品浏览子路径显式登记，由 V6 mobile-mall-content-v1 承接。
            "/api/mobile/mall/v1/categories", "/api/mobile/mall/v1/products/**",
            "/api/mobile/mall/v1/recommend/products", "/api/mobile/mall/v1/channels",
            "/api/mobile/mall/v1/banners", "/api/mobile/mall/v1/topics/**",
            // 服务页移动路由（EDD-SGW-DSN-CR-007）：先登记网关路由与策略，iOS 调用点随后续 iOS CR 合入。
            "/api/mobile/service/v1/**",
            // 意见反馈移动路由（EDD-SGW-DSN-CR-009）：先登记网关路由，iOS FeedbackAPI.swift 同批纳入扫描清单。
            "/api/mobile/crm/v1/feedback/**");

    /**
     * App 在用前缀（A1–A6 为 V3 基线；A7–A13 为终审 B-2 补登）
     * <p>
     * {@code vehicleControl = true} 的条目为车控类：认证策略必须为
     * {@link AccessMode#AUTHENTICATED} + {@code allowed_client_types=MOBILE} + 权限点/scope，
     * 严禁 {@link AccessMode#ANONYMOUS} 与 {@link AccessMode#OPTIONAL}（终审 B-2 / CR-006 INV-1 显式断言）。
     */
    public static final List<AppPrefix> APP_IN_USE_PREFIXES = List.of(
            // ---- V3 基线（A1–A6）----
            new AppPrefix("/api/mobile/auth/v1/**", "mobile-auth-v1", AccessMode.ANONYMOUS, "sec-ciam", false),
            new AppPrefix("/api/mobile/vso/v1/**", "mobile-vso-v1", AccessMode.AUTHENTICATED, "otd-vso", false),
            new AppPrefix("/api/mobile/saleModel/v1/**", "mobile-sale-model-v1", AccessMode.AUTHENTICATED, "otd-vso", false),
            new AppPrefix("/api/mobile/account/v1/**", "mobile-account-v1", AccessMode.AUTHENTICATED, "sec-ciam", false),
            new AppPrefix("/api/mobile/activation/v1/**", "mobile-activation-v1", AccessMode.AUTHENTICATED, "iov-tsp", false),
            new AppPrefix("/api/mobile/v1/risk", "mobile-risk-v1", AccessMode.AUTHENTICATED, "sec-ciam", false),
            // ---- 终审 B-2 补登（A7–A13）：车控类严禁匿名 ----
            new AppPrefix("/unlockVehicle", "mobile-vehicle-unlock", AccessMode.AUTHENTICATED, "rvc-service", true),
            new AppPrefix("/lockVehicle", "mobile-vehicle-lock", AccessMode.AUTHENTICATED, "rvc-service", true),
            new AppPrefix("/setWindow", "mobile-vehicle-window", AccessMode.AUTHENTICATED, "rvc-service", true),
            new AppPrefix("/setTrunk", "mobile-vehicle-trunk", AccessMode.AUTHENTICATED, "rvc-service", true),
            new AppPrefix("/mp/rvc/**", "mobile-rvc-v1", AccessMode.AUTHENTICATED, "rvc-service", true),
            // ---- 账号类（AUTHENTICATED + MOBILE）----
            new AppPrefix("/mp/account/**", "mobile-account-mp-v1", AccessMode.AUTHENTICATED, "tsp-account", false),
            new AppPrefix("/account/mp/account/**", "mobile-account-info-v1", AccessMode.AUTHENTICATED, "tsp-account", false),
            // ---- V6 业务域补登（A14–A20，EDD-SGW-DSN-CR-005 附带修复）----
            new AppPrefix("/api/mobile/explore/v1/**", "mobile-explore-v1", AccessMode.ANONYMOUS, "mkt-cms", false),
            new AppPrefix("/api/mobile/vehicleBody/v1/**", "mobile-vehiclebody-v1", AccessMode.ANONYMOUS, "edd-mdm",
                    false),
            new AppPrefix("/api/mobile/mall/v1/**", "mobile-mall-v1", AccessMode.AUTHENTICATED, "mkt-mall", false),
            new AppPrefix("/api/mobile/remote-operation/v1/**", "mobile-remote-operation-v1",
                    AccessMode.AUTHENTICATED, "iov-tsp", false),
            new AppPrefix("/api/mobile/message/v1/**", "mobile-message-v1", AccessMode.AUTHENTICATED, "edd-umr",
                    false),
            new AppPrefix("/api/mobile/comm/v1/**", "mobile-comm-v1", AccessMode.AUTHENTICATED, "mkt-comm", false),
            new AppPrefix("/api/mobile/points/v1/**", "mobile-points-v1", AccessMode.AUTHENTICATED, "mkt-points",
                    false),
            // ---- CR-007 服务页（OPTIONAL：匿名可读 / 带令牌个性化，令牌无效 401 不降级）----
            new AppPrefix("/api/mobile/service/v1/**", "mobile-service-v1", AccessMode.OPTIONAL, "mkt-cms",
                    false),
            // ---- CR-008 能源服务（AUTHENTICATED + MOBILE，复用 sgw-mobile-user）----
            new AppPrefix("/api/mobile/energy/**", "mobile-energy-v1", AccessMode.AUTHENTICATED, "iov-es",
                    false),
            // ---- CR-009 意见反馈（AUTHENTICATED + MOBILE，复用 sgw-mobile-user）----
            new AppPrefix("/api/mobile/crm/v1/feedback/**", "mobile-crm-feedback-v1",
                    AccessMode.AUTHENTICATED, "mkt-crm", false),
            // ---- CR-010 售后服务网点（AUTHENTICATED + MOBILE，复用 sgw-mobile-user）----
            new AppPrefix("/api/mobile/service-network/**", "mobile-service-network-v1",
                    AccessMode.AUTHENTICATED, "afs-asc", false),
            // ---- CR-011 App 版本检查（ANONYMOUS 只读，复用 sgw-anon-mobile-content）----
            new AppPrefix("/api/mobile/app/version/v1/**", "mobile-app-version-v1",
                    AccessMode.ANONYMOUS, "mkt-cms", false));

    /**
     * 可选认证（EDD-SGW-DSN-CR-006 INV-1）禁用的车控/敏感前缀。
     * <p>
     * {@code AccessMode.OPTIONAL} 只适用于「同一条 GET 既要匿名可读又要登录个性化」的内容型双向语义路由；
     * 车控指令、账号凭据、激活绑定、远程控车、风控、积分/消息等用户资产域，以及内部服务域
     * （{@code /api/service/**}，含管理面）必须在校验阶段就被拦下（{@code SGW-400001}），
     * 不允许因为「带了合法令牌就放行」而提升攻击面。
     * <p>
     * 新增敏感前缀时必须同步登记到本清单；{@link #APP_IN_USE_PREFIXES} 中
     * {@code vehicleControl = true} 的条目由静态初始化块强制覆盖。
     */
    public static final List<String> OPTIONAL_FORBIDDEN_PREFIXES = List.of(
            // ---- 车控类（与 APP_IN_USE_PREFIXES 中 vehicleControl = true 条目一致）----
            "/unlockVehicle", "/lockVehicle", "/setWindow", "/setTrunk", "/mp/rvc/**",
            // ---- 内部服务域与管理面 ----
            "/api/service/**",
            // ---- 认证/账号/激活/风控/用户资产等敏感域 ----
            "/api/mobile/auth/v1/**", "/api/mobile/account/v1/**", "/mp/account/**",
            "/account/mp/account/**", "/api/mobile/activation/v1/**", "/api/vehicle/activation/v1/**",
            "/api/mobile/remote-operation/v1/**", "/api/mobile/v1/risk",
            "/api/mobile/message/v1/**", "/api/mobile/points/v1/**");

    static {
        // INV-1 不变式：车控条目一旦漏登到禁用清单，立即在类加载时失败（而不是上线后才发现）
        for (AppPrefix prefix : APP_IN_USE_PREFIXES) {
            if (prefix.vehicleControl() && OPTIONAL_FORBIDDEN_PREFIXES.stream()
                    .noneMatch(forbidden -> covers(forbidden, prefix.prefix()))) {
                throw new IllegalStateException("车控前缀未登记到 OPTIONAL 禁用清单: " + prefix.prefix());
            }
        }
    }

    private SgwAppPathCatalog() {
    }

    /**
     * 该路由路径是否允许使用 {@link AccessMode#OPTIONAL}（INV-1）
     *
     * @param path 路由匹配路径（支持 {@code /**} 通配）
     * @return 允许为 true；车控/敏感前缀为 false
     */
    public static boolean optionalAllowed(String path) {
        if (path == null || path.isBlank()) {
            return true;
        }
        return OPTIONAL_FORBIDDEN_PREFIXES.stream().noneMatch(forbidden -> covers(forbidden, path));
    }

    /**
     * 禁用前缀是否覆盖目标路径（按段边界匹配，{@code /**} 覆盖零段）
     */
    private static boolean covers(String forbidden, String path) {
        if (forbidden.endsWith("/**")) {
            String base = forbidden.substring(0, forbidden.length() - 3);
            return path.equals(base) || path.startsWith(base + "/");
        }
        return path.equals(forbidden) || path.startsWith(forbidden + "/");
    }

    /**
     * App 在用前缀条目
     *
     * @param prefix         路径前缀（可能为精确路径）
     * @param routeCode      期望命中的路由编码（与 V3/V4 种子一致）
     * @param accessMode     期望的访问模式（内容型双向语义路由可为 {@link AccessMode#OPTIONAL}，
     *                       车控/敏感前缀严禁，见 {@link #OPTIONAL_FORBIDDEN_PREFIXES}）
     * @param targetService  期望的目标服务 ID
     * @param vehicleControl 是否车控类（车控类严禁匿名）
     */
    public record AppPrefix(String prefix, String routeCode, AccessMode accessMode, String targetService,
                            boolean vehicleControl) {
    }

}
