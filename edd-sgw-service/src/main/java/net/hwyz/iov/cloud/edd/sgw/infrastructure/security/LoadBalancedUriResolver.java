package net.hwyz.iov.cloud.edd.sgw.infrastructure.security;

import org.springframework.cloud.client.ServiceInstance;
import org.springframework.cloud.client.loadbalancer.DefaultRequest;
import org.springframework.cloud.client.loadbalancer.Response;
import org.springframework.cloud.client.loadbalancer.reactive.ReactiveLoadBalancer;
import org.springframework.cloud.loadbalancer.support.LoadBalancerClientFactory;
import org.springframework.stereotype.Component;
import reactor.core.publisher.Mono;

/**
 * {@code lb://} 地址解析器（EDD-SGW-DSN-CR-005）。
 * <p>
 * 复用 Nacos 服务发现选择一个可用实例，把 {@code lb://serviceId/path} 解析为具体 HTTP 地址。
 * JWKS 与 AppKey 查询共用同一解析口径，避免两处负载均衡行为漂移。
 *
 * @author hwyz_leo
 */
@Component
public class LoadBalancedUriResolver {

    private final LoadBalancerClientFactory loadBalancerClientFactory;

    public LoadBalancedUriResolver(LoadBalancerClientFactory loadBalancerClientFactory) {
        this.loadBalancerClientFactory = loadBalancerClientFactory;
    }

    /**
     * 解析地址
     *
     * @param uri 原地址，支持 {@code lb://} 前缀
     * @return 具体地址
     */
    public Mono<String> resolve(String uri) {
        if (uri == null || uri.isBlank()) {
            return Mono.error(new IllegalStateException("未配置服务地址"));
        }
        if (!uri.startsWith("lb://")) {
            return Mono.just(uri);
        }
        String remainder = uri.substring("lb://".length());
        int slash = remainder.indexOf('/');
        String serviceId = slash < 0 ? remainder : remainder.substring(0, slash);
        String path = slash < 0 ? "/" : remainder.substring(slash);
        ReactiveLoadBalancer<ServiceInstance> loadBalancer = loadBalancerClientFactory.getInstance(serviceId);
        return Mono.from(loadBalancer.choose(new DefaultRequest<>(new Object())))
                .flatMap((Response<ServiceInstance> response) -> {
                    if (response == null || !response.hasServer()) {
                        return Mono.error(new IllegalStateException("未找到服务实例: " + serviceId));
                    }
                    ServiceInstance instance = response.getServer();
                    String scheme = instance.isSecure() ? "https" : "http";
                    int port = instance.getPort() > 0 ? instance.getPort() : (instance.isSecure() ? 443 : 80);
                    return Mono.just(scheme + "://" + instance.getHost() + ":" + port + path);
                });
    }

}
