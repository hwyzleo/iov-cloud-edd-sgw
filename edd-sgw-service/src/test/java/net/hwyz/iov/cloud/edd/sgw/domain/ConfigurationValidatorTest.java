package net.hwyz.iov.cloud.edd.sgw.domain;

import net.hwyz.iov.cloud.edd.sgw.api.enums.AccessMode;
import net.hwyz.iov.cloud.edd.sgw.api.enums.CanaryStableKey;
import net.hwyz.iov.cloud.edd.sgw.api.enums.RouteTargetType;
import net.hwyz.iov.cloud.edd.sgw.config.SgwProperties;
import net.hwyz.iov.cloud.edd.sgw.domain.model.AuthPolicy;
import net.hwyz.iov.cloud.edd.sgw.domain.model.CanaryConditions;
import net.hwyz.iov.cloud.edd.sgw.domain.model.CanaryPolicy;
import net.hwyz.iov.cloud.edd.sgw.domain.model.CanaryRule;
import net.hwyz.iov.cloud.edd.sgw.domain.model.CanaryTarget;
import net.hwyz.iov.cloud.edd.sgw.domain.model.RouteDefinition;
import net.hwyz.iov.cloud.edd.sgw.domain.model.RouteMatch;
import net.hwyz.iov.cloud.edd.sgw.domain.model.RouteTarget;
import net.hwyz.iov.cloud.edd.sgw.domain.model.SgwConfiguration;
import net.hwyz.iov.cloud.edd.sgw.domain.validation.ConfigurationValidator;
import net.hwyz.iov.cloud.edd.sgw.domain.validation.PolicyValidator;
import net.hwyz.iov.cloud.edd.sgw.domain.validation.RouteValidator;
import net.hwyz.iov.cloud.edd.sgw.domain.validation.ValidationError;
import net.hwyz.iov.cloud.edd.sgw.domain.validation.ValidationResult;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * 完整配置校验器测试。
 *
 * @author hwyz_leo
 */
class ConfigurationValidatorTest {

    private final SgwProperties properties = new SgwProperties();

    private final ConfigurationValidator validator = new ConfigurationValidator(
            new RouteValidator(), new PolicyValidator(), properties);

    @Test
    @DisplayName("重复编码与缺失引用被拒绝")
    void duplicatesAndMissingReferences() {
        RouteDefinition route = route("vehicle-profile", 100);
        route.setAuthPolicyCode("missing");
        RouteDefinition duplicate = route("vehicle-profile", 200);
        SgwConfiguration configuration = SgwConfiguration.builder()
                .routes(List.of(route, duplicate))
                .build();
        ValidationResult result = validator.validate(configuration);
        assertThat(result.errors()).extracting(ValidationError::field)
                .contains("routes", "routes[vehicle-profile].authPolicyCode");
    }

    @Test
    @DisplayName("同优先级等价匹配被视为歧义")
    void ambiguousRoutes() {
        SgwConfiguration configuration = SgwConfiguration.builder()
                .routes(List.of(route("route-a", 100), route("route-b", 100)))
                .build();
        ValidationResult result = validator.validate(configuration);
        assertThat(result.valid()).isFalse();
        assertThat(result.message()).contains("歧义");
    }

    @Test
    @DisplayName("匿名路由不得使用车辆稳定键")
    void canaryStableKeyAvailability() {
        RouteDefinition route = route("route-a", 100);
        route.setCanaryPolicyCode("canary");
        AuthPolicy authPolicy = AuthPolicy.builder()
                .policyCode("anonymous")
                .policyName("匿名")
                .accessMode(AccessMode.ANONYMOUS)
                .enabled(true)
                .build();
        route.setAuthPolicyCode("anonymous");
        CanaryPolicy canaryPolicy = CanaryPolicy.builder()
                .policyCode("canary")
                .policyName("灰度")
                .stableKey(CanaryStableKey.VEHICLE_ID)
                .enabled(true)
                .rules(List.of(CanaryRule.builder()
                        .priority(1)
                        .conditions(CanaryConditions.builder().clientTypes(List.of("MOBILE")).build())
                        .targets(List.of(CanaryTarget.builder()
                                .type(RouteTargetType.SERVICE)
                                .serviceId("edd-vmd-service")
                                .weight(100)
                                .build()))
                        .build()))
                .build();
        SgwConfiguration configuration = SgwConfiguration.builder()
                .routes(List.of(route))
                .authPolicies(List.of(authPolicy))
                .canaryPolicies(List.of(canaryPolicy))
                .build();
        ValidationResult result = validator.validate(configuration);
        assertThat(result.message()).contains("灰度稳定键");
    }

    @Test
    @DisplayName("路由未绑定认证授权策略时不能使用灰度策略（去匿名缺省）")
    void canaryRequiresEffectivePolicy() {
        RouteDefinition route = route("route-a", 100);
        route.setCanaryPolicyCode("canary");
        CanaryPolicy canaryPolicy = canaryPolicy();
        SgwConfiguration configuration = SgwConfiguration.builder()
                .routes(List.of(route))
                .canaryPolicies(List.of(canaryPolicy))
                .build();
        ValidationResult result = validator.validate(configuration);
        assertThat(result.valid()).isFalse();
        assertThat(result.errors()).extracting(ValidationError::field)
                .contains("routes[route-a].authPolicyCode");
        assertThat(result.message()).contains("路由未绑定有效认证授权策略");
    }

    @Test
    @DisplayName("可选认证（OPTIONAL）不得用于车控/敏感前缀，内容型前缀允许（INV-1）")
    void optionalModeScopeRestricted() {
        RouteDefinition vehicleControl = RouteDefinition.builder()
                .routeCode("unlock")
                .routeName("解锁")
                .priority(100)
                .enabled(true)
                .match(RouteMatch.builder().paths(List.of("/unlockVehicle")).methods(List.of("POST")).build())
                .target(RouteTarget.builder().type(RouteTargetType.SERVICE).serviceId("rvc-service").build())
                .authPolicyCode("mobile-optional")
                .build();
        AuthPolicy optional = AuthPolicy.builder()
                .policyCode("mobile-optional")
                .policyName("可选认证")
                .accessMode(AccessMode.OPTIONAL)
                .allowedClientTypes(List.of("MOBILE"))
                .enabled(true)
                .build();
        ValidationResult rejected = validator.validate(SgwConfiguration.builder()
                .routes(List.of(vehicleControl))
                .authPolicies(List.of(optional))
                .build());
        assertThat(rejected.errors()).extracting(ValidationError::field)
                .contains("routes[unlock].authPolicyCode");
        assertThat(rejected.message()).contains("车控/敏感前缀");

        RouteDefinition content = RouteDefinition.builder()
                .routeCode("comm")
                .routeName("社区")
                .priority(200)
                .enabled(true)
                .match(RouteMatch.builder().paths(List.of("/api/mobile/comm/v1/**")).methods(List.of("GET")).build())
                .target(RouteTarget.builder().type(RouteTargetType.SERVICE).serviceId("mkt-comm").build())
                .authPolicyCode("mobile-optional")
                .build();
        ValidationResult allowed = validator.validate(SgwConfiguration.builder()
                .routes(List.of(content))
                .authPolicies(List.of(optional))
                .build());
        assertThat(allowed.valid()).as(allowed.message()).isTrue();
    }

    @Test
    @DisplayName("可选认证（OPTIONAL）路由不得使用认证主体作为灰度稳定键（INV-5）")
    void optionalCanaryStableKeyRejected() {
        RouteDefinition route = route("/api/mobile/comm/v1/**");
        route.setCanaryPolicyCode("subject-canary");
        route.setAuthPolicyCode("mobile-optional");
        AuthPolicy optional = AuthPolicy.builder()
                .policyCode("mobile-optional")
                .policyName("可选认证")
                .accessMode(AccessMode.OPTIONAL)
                .allowedClientTypes(List.of("MOBILE"))
                .enabled(true)
                .build();
        CanaryPolicy canary = CanaryPolicy.builder()
                .policyCode("subject-canary")
                .policyName("按主体灰度")
                .stableKey(CanaryStableKey.AUTHENTICATED_SUBJECT)
                .enabled(true)
                .rules(List.of(CanaryRule.builder()
                        .priority(1)
                        .conditions(CanaryConditions.builder().clientTypes(List.of("MOBILE")).build())
                        .targets(List.of(CanaryTarget.builder()
                                .type(RouteTargetType.SERVICE)
                                .serviceId("mkt-comm")
                                .weight(100)
                                .build()))
                        .build()))
                .build();
        ValidationResult result = validator.validate(SgwConfiguration.builder()
                .routes(List.of(route))
                .authPolicies(List.of(optional))
                .canaryPolicies(List.of(canary))
                .build());
        assertThat(result.errors()).extracting(ValidationError::field)
                .contains("routes[route-a].canaryPolicyCode");
        assertThat(result.message()).contains("AUTHENTICATED_SUBJECT");
    }

    private RouteDefinition route(String path) {
        RouteDefinition route = route("route-a", 100);
        route.setMatch(RouteMatch.builder().paths(List.of(path)).methods(List.of("GET")).build());
        return route;
    }

    private CanaryPolicy canaryPolicy() {
        return CanaryPolicy.builder()
                .policyCode("canary")
                .policyName("灰度")
                .stableKey(CanaryStableKey.SOURCE_IP)
                .enabled(true)
                .rules(List.of(CanaryRule.builder()
                        .priority(1)
                        .conditions(CanaryConditions.builder().clientTypes(List.of("MOBILE")).build())
                        .targets(List.of(CanaryTarget.builder()
                                .type(RouteTargetType.SERVICE)
                                .serviceId("edd-vmd")
                                .weight(100)
                                .build()))
                        .build()))
                .build();
    }

    private RouteDefinition route(String code, int priority) {
        return RouteDefinition.builder()
                .routeCode(code)
                .routeName(code)
                .priority(priority)
                .enabled(true)
                .match(RouteMatch.builder()
                        .paths(List.of("/vehicle/profile/**"))
                        .methods(List.of("GET"))
                        .build())
                .target(RouteTarget.builder().type(RouteTargetType.SERVICE)
                        .serviceId("edd-vmd-service").build())
                .authPolicyCode("anonymous")
                .build();
    }

}
