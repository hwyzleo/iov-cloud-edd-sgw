package net.hwyz.iov.cloud.edd.sgw.adapter.web;

import lombok.extern.slf4j.Slf4j;
import net.hwyz.iov.cloud.edd.sgw.api.enums.AccessMode;
import net.hwyz.iov.cloud.edd.sgw.common.SgwErrorCode;
import net.hwyz.iov.cloud.edd.sgw.common.SgwException;
import net.hwyz.iov.cloud.edd.sgw.config.SgwProperties;
import net.hwyz.iov.cloud.edd.sgw.infrastructure.gateway.CompiledRoute;
import net.hwyz.iov.cloud.edd.sgw.infrastructure.gateway.CompiledSnapshot;
import net.hwyz.iov.cloud.edd.sgw.infrastructure.gateway.GovernanceHandler;
import net.hwyz.iov.cloud.edd.sgw.infrastructure.gateway.RequestAttributes;
import net.hwyz.iov.cloud.edd.sgw.infrastructure.gateway.RouteMatcher;
import net.hwyz.iov.cloud.edd.sgw.domain.model.AuthPolicy;
import net.hwyz.iov.cloud.edd.sgw.infrastructure.gateway.SgwRouteMetrics;
import net.hwyz.iov.cloud.edd.sgw.infrastructure.gateway.SnapshotManager;
import net.hwyz.iov.cloud.edd.sgw.infrastructure.gateway.SourceIpResolver;
import net.hwyz.iov.cloud.edd.sgw.infrastructure.security.RequestAuthorizer;
import org.springframework.core.Ordered;
import org.springframework.core.io.buffer.DataBuffer;
import org.springframework.core.io.buffer.DataBufferLimitException;
import org.springframework.core.io.buffer.DataBufferUtils;
import org.springframework.http.HttpHeaders;
import org.springframework.http.server.reactive.ServerHttpRequest;
import org.springframework.http.server.reactive.ServerHttpRequestDecorator;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ServerWebExchange;
import org.springframework.web.server.WebFilter;
import org.springframework.web.server.WebFilterChain;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;

import java.util.List;
import java.util.Optional;

/**
 * 网关运行时过滤器：捕获单一快照、匹配路由、认证授权、治理与转发。
 *
 * @author hwyz_leo
 */
@Slf4j
@Component
public class SgwRuntimeWebFilter implements WebFilter, Ordered {

    private static final List<String> EXCLUDED_PREFIXES = List.of("/api/service/sgw/v1", "/actuator", "/favicon.ico");

    private final SnapshotManager snapshotManager;

    private final RouteMatcher routeMatcher;

    private final RequestAuthorizer requestAuthorizer;

    private final GovernanceHandler governanceHandler;

    private final SourceIpResolver sourceIpResolver;

    private final SgwResponseWriter responseWriter;

    private final SgwRouteMetrics metrics;

    private final SgwProperties properties;

    public SgwRuntimeWebFilter(SnapshotManager snapshotManager, RouteMatcher routeMatcher,
                               RequestAuthorizer requestAuthorizer, GovernanceHandler governanceHandler,
                               SourceIpResolver sourceIpResolver, SgwResponseWriter responseWriter,
                               SgwRouteMetrics metrics, SgwProperties properties) {
        this.snapshotManager = snapshotManager;
        this.routeMatcher = routeMatcher;
        this.requestAuthorizer = requestAuthorizer;
        this.governanceHandler = governanceHandler;
        this.sourceIpResolver = sourceIpResolver;
        this.responseWriter = responseWriter;
        this.metrics = metrics;
        this.properties = properties;
    }

    @Override
    public Mono<Void> filter(ServerWebExchange exchange, WebFilterChain chain) {
        String path = exchange.getRequest().getPath().value();
        if (EXCLUDED_PREFIXES.stream().anyMatch(path::startsWith)) {
            return chain.filter(exchange);
        }
        CompiledSnapshot snapshot = snapshotManager.current();
        if (snapshot == null || !snapshotManager.isReady()) {
            return responseWriter.write(exchange, SgwErrorCode.UPSTREAM_UNAVAILABLE, "服务网关未就绪");
        }
        exchange.getAttributes().put(RequestAttributes.SNAPSHOT, snapshot);
        String sourceIp = sourceIpResolver.resolve(exchange.getRequest());
        if (sourceIp != null) {
            exchange.getAttributes().put(RequestAttributes.SOURCE_IP, sourceIp);
        }
        Optional<CompiledRoute> matched = routeMatcher.match(snapshot, exchange.getRequest());
        if (matched.isEmpty()) {
            metrics.routeMiss();
            return responseWriter.write(exchange, SgwErrorCode.ROUTE_NOT_FOUND);
        }
        CompiledRoute route = matched.get();
        metrics.routeHit(route.routeCode(), accessMode(snapshot, route));
        exchange.getAttributes().put(RequestAttributes.ROUTE, route);
        return cacheSignatureBody(exchange, snapshot, route)
                .flatMap(prepared -> requestAuthorizer.authorize(prepared, snapshot, route))
                .flatMap(result -> {
                    if (result.identity() != null) {
                        result.exchange().getAttributes().put(RequestAttributes.IDENTITY, result.identity());
                    }
                    return governanceHandler.handle(result.exchange(), snapshot, route, sourceIp);
                });
    }

    /**
     * 为需要 APP 签名的路由缓存请求体（EDD-SGW-DSN-CR-005 §12.5）。
     * <p>
     * 验签必须读取原始字节，而转发仍需完整请求体，因此先缓存再装饰请求；超过上限即拒绝，不转发。
     *
     * @param exchange 交换
     * @param snapshot 快照
     * @param route    路由
     * @return 可继续处理的交换
     */
    private Mono<ServerWebExchange> cacheSignatureBody(ServerWebExchange exchange, CompiledSnapshot snapshot,
                                                       CompiledRoute route) {
        AuthPolicy policy = resolvePolicy(snapshot, route);
        if (policy == null || !policy.requiresSignature()) {
            return Mono.just(exchange);
        }
        int maxBodyBytes = properties.getSecurity().getApp().getMaxBodyBytes();
        return DataBufferUtils.join(exchange.getRequest().getBody(), maxBodyBytes)
                .map(this::readBytes)
                .defaultIfEmpty(new byte[0])
                .map(body -> {
                    exchange.getAttributes().put(RequestAttributes.CACHED_BODY, body);
                    return withCachedBody(exchange, body);
                })
                .onErrorMap(DataBufferLimitException.class, error -> new SgwException(
                        SgwErrorCode.APP_SIGNATURE_INVALID, "请求体超出签名校验上限"));
    }

    private byte[] readBytes(DataBuffer buffer) {
        byte[] bytes = new byte[buffer.readableByteCount()];
        buffer.read(bytes);
        DataBufferUtils.release(buffer);
        return bytes;
    }

    private ServerWebExchange withCachedBody(ServerWebExchange exchange, byte[] body) {
        ServerHttpRequest decorated = new ServerHttpRequestDecorator(exchange.getRequest()) {
            @Override
            public HttpHeaders getHeaders() {
                HttpHeaders headers = new HttpHeaders();
                headers.putAll(super.getHeaders());
                headers.setContentLength(body.length);
                return headers;
            }

            @Override
            public Flux<DataBuffer> getBody() {
                if (body.length == 0) {
                    return Flux.empty();
                }
                return Flux.defer(() -> Flux.just(exchange.getResponse().bufferFactory().wrap(body)));
            }
        };
        return exchange.mutate().request(decorated).build();
    }

    private AuthPolicy resolvePolicy(CompiledSnapshot snapshot, CompiledRoute route) {
        String policyCode = route.getDefinition().getAuthPolicyCode();
        if (policyCode == null) {
            return null;
        }
        return snapshot.getAuthPolicies().get(policyCode);
    }

    /**
     * 路由绑定的访问模式（用于指标标签；策略缺失时为 null，不影响 fail-closed 判定）
     */
    private AccessMode accessMode(CompiledSnapshot snapshot, CompiledRoute route) {
        AuthPolicy policy = resolvePolicy(snapshot, route);
        return policy == null ? null : policy.getAccessMode();
    }

    @Override
    public int getOrder() {
        return Ordered.HIGHEST_PRECEDENCE + 100;
    }

}
