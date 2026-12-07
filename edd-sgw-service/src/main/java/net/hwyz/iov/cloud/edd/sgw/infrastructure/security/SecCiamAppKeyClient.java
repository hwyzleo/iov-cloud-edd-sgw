package net.hwyz.iov.cloud.edd.sgw.infrastructure.security;

import com.fasterxml.jackson.databind.JsonNode;
import io.netty.channel.ChannelOption;
import lombok.extern.slf4j.Slf4j;
import net.hwyz.iov.cloud.edd.sgw.common.Json;
import net.hwyz.iov.cloud.edd.sgw.common.SgwErrorCode;
import net.hwyz.iov.cloud.edd.sgw.common.SgwException;
import net.hwyz.iov.cloud.edd.sgw.config.SgwProperties;
import org.springframework.http.client.reactive.ReactorClientHttpConnector;
import org.springframework.stereotype.Component;
import org.springframework.web.reactive.function.client.WebClient;
import org.springframework.web.reactive.function.client.WebClientResponseException;
import org.springframework.web.util.UriUtils;
import reactor.core.publisher.Mono;
import reactor.netty.http.client.HttpClient;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.time.format.DateTimeParseException;

/**
 * SEC-CIAM AppKey 查询客户端（EDD-SGW-DSN-CR-005 §12.3）。
 * <p>
 * 对齐 SEC-CIAM-DSN-CR-010 §15.4 实际实现：
 * <ul>
 *   <li>{@code GET {baseUri}/{appId}/secret}，请求头 {@code X-Caller-Service: edd-sgw}；</li>
 *   <li>成功返回裸 {@code {appId, secret, status, secretVersion, expiresAt, updatedAt}}，无 ApiResponse 信封；</li>
 *   <li>机器面业务错误为 HTTP 422 + {@code {code, message}}：
 *       {@code 701337/701338/701339} 表示不存在/过期/吊销，按“无可用密钥”处理；
 *       {@code 701342}（托管不可用/开关关闭）、{@code 701303}（调用方未授权）与传输错误
 *       一律显式失败，由 {@link AppKeyStore} 按容忍时限决定是否沿用缓存。</li>
 * </ul>
 *
 * @author hwyz_leo
 */
@Slf4j
@Component
public class SecCiamAppKeyClient implements AppKeyClient {

    private static final String APP_KEY_NOT_FOUND = "701337";

    private static final String APP_KEY_EXPIRED = "701338";

    private static final String APP_KEY_REVOKED = "701339";

    private final SgwProperties properties;

    private final LoadBalancedUriResolver uriResolver;

    private final WebClient webClient;

    public SecCiamAppKeyClient(SgwProperties properties, LoadBalancedUriResolver uriResolver) {
        this.properties = properties;
        this.uriResolver = uriResolver;
        SgwProperties.App app = properties.getSecurity().getApp();
        HttpClient httpClient = HttpClient.create()
                .option(ChannelOption.CONNECT_TIMEOUT_MILLIS, app.getConnectTimeoutMillis())
                .responseTimeout(Duration.ofMillis(app.getResponseTimeoutMillis()));
        this.webClient = WebClient.builder()
                .clientConnector(new ReactorClientHttpConnector(httpClient))
                .build();
    }

    @Override
    public Mono<AppKeySecret> findSecret(String appId) {
        SgwProperties.App app = properties.getSecurity().getApp();
        String baseUri = trimTrailingSlash(app.getBaseUri());
        String target = baseUri + "/" + UriUtils.encodePathSegment(appId, StandardCharsets.UTF_8) + "/secret";
        return uriResolver.resolve(target)
                .flatMap(uri -> webClient.get()
                        .uri(uri)
                        .header(app.getCallerServiceHeader(), app.getCallerService())
                        .retrieve()
                        .bodyToMono(JsonNode.class)
                        .flatMap(body -> Mono.justOrEmpty(toSecret(appId, body))))
                .onErrorResume(WebClientResponseException.class, error -> mapRemoteError(appId, error));
    }

    private AppKeySecret toSecret(String requestedAppId, JsonNode body) {
        if (body == null) {
            throw new IllegalStateException("AppKey 响应为空");
        }
        String status = text(body, "status");
        String secret = text(body, "secret");
        if (status != null && !"ACTIVE".equalsIgnoreCase(status)) {
            return null;
        }
        if (secret == null || secret.isBlank()) {
            return null;
        }
        String appId = text(body, "appId");
        Instant expiresAt = instant(text(body, "expiresAt"));
        if (expiresAt != null && !expiresAt.isAfter(Instant.now())) {
            return null;
        }
        Integer version = null;
        JsonNode versionNode = body.get("secretVersion");
        if (versionNode != null && versionNode.isNumber()) {
            version = versionNode.asInt();
        }
        return new AppKeySecret(appId == null || appId.isBlank() ? requestedAppId : appId,
                secret, version, expiresAt);
    }

    private Mono<AppKeySecret> mapRemoteError(String appId, WebClientResponseException error) {
        String code = errorCode(error.getResponseBodyAsString());
        boolean notActive = APP_KEY_NOT_FOUND.equals(code)
                || APP_KEY_EXPIRED.equals(code)
                || APP_KEY_REVOKED.equals(code);
        if (notActive) {
            log.debug("AppKey 不可用（不存在/过期/吊销）: appId={}, code={}", appId, code);
            return Mono.empty();
        }
        log.warn("AppKey 查询失败: appId={}, status={}, code={}",
                appId, error.getStatusCode().value(), code);
        return Mono.error(new SgwException(SgwErrorCode.UPSTREAM_UNAVAILABLE, "AppKey 服务不可用", error));
    }

    private String errorCode(String body) {
        if (body == null || body.isBlank()) {
            return null;
        }
        try {
            JsonNode node = Json.tree(body);
            String code = text(node, "code");
            return code == null || code.isBlank() ? null : code;
        } catch (RuntimeException e) {
            return null;
        }
    }

    private String text(JsonNode node, String field) {
        JsonNode value = node.get(field);
        return value == null || value.isNull() ? null : value.asText();
    }

    private Instant instant(String value) {
        if (value == null || value.isBlank()) {
            return null;
        }
        try {
            return Instant.parse(value);
        } catch (DateTimeParseException e) {
            return null;
        }
    }

    private String trimTrailingSlash(String value) {
        String trimmed = value == null ? "" : value.trim();
        while (trimmed.endsWith("/")) {
            trimmed = trimmed.substring(0, trimmed.length() - 1);
        }
        return trimmed;
    }

}
