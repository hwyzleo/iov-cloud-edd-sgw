package net.hwyz.iov.cloud.edd.sgw.infrastructure.gateway;

import net.hwyz.iov.cloud.edd.sgw.api.enums.RouteTargetType;
import net.hwyz.iov.cloud.edd.sgw.common.SgwErrorCode;
import net.hwyz.iov.cloud.edd.sgw.common.SgwException;
import net.hwyz.iov.cloud.edd.sgw.config.SgwProperties;
import net.hwyz.iov.cloud.edd.sgw.domain.model.RewritePath;
import net.hwyz.iov.cloud.edd.sgw.domain.model.RouteDefinition;
import net.hwyz.iov.cloud.edd.sgw.domain.model.RouteTarget;
import net.hwyz.iov.cloud.edd.sgw.domain.model.RouteTransform;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpMethod;
import org.springframework.mock.http.server.reactive.MockServerHttpRequest;
import org.springframework.mock.web.server.MockServerWebExchange;
import reactor.core.publisher.Mono;
import reactor.netty.DisposableServer;
import reactor.netty.http.server.HttpServer;
import reactor.netty.http.server.HttpServerRequest;

import java.net.URI;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * 上游转发编码透传测试（SGW BUG：query/path 被二次编码）。
 * <p>
 * 通过本地 Reactor Netty 回显服务断言“上游实际收到的原始 URI”，
 * 不依赖上游解码结果，也不依赖 {@code queryParam}（那是解码后的值）。
 *
 * @author hwyz_leo
 */
class UpstreamForwarderTest {

    private DisposableServer upstream;

    private UpstreamForwarder forwarder;

    /** 上游收到的原始 URI（含 query，未解码） */
    private final List<String> receivedUris = new CopyOnWriteArrayList<>();

    /** 上游收到的请求头 */
    private final List<Map<String, String>> receivedHeaders = new CopyOnWriteArrayList<>();

    @BeforeEach
    void startUpstream() {
        upstream = HttpServer.create()
                .host("127.0.0.1")
                .port(0)
                .handle((request, response) -> {
                    receivedUris.add(request.uri());
                    receivedHeaders.add(collectHeaders(request));
                    return response.status(200)
                            .header("Content-Type", "application/json")
                            .sendString(Mono.just("{\"code\":\"000000\"}"))
                            .then();
                })
                .bindNow();
        forwarder = new UpstreamForwarder(null, new SgwProperties());
    }

    @AfterEach
    void stopUpstream() {
        upstream.disposeNow();
    }

    @Test
    @DisplayName("中文查询参数按原始编码透传，上游解码后为中文")
    void forwardsEncodedChineseQueryUnchanged() {
        String rawQuery = "keyword=%E5%86%AC%E5%A4%A9";
        String seen = forward("/api/mobile/explore/v1/search", rawQuery, null);

        assertThat(seen).isEqualTo("/api/mobile/explore/v1/search?" + rawQuery);
        assertThat(seen).doesNotContain("%25E5");
        assertThat(decodeQuery(seen)).isEqualTo("keyword=冬天");
    }

    @Test
    @DisplayName("不透明游标中的 %2B/%2F/%3D 原样透传，不被翻成 %252B")
    void forwardsOpaqueCursorUnchanged() {
        String rawQuery = "cursor=a%2Bb%2Fc%3D";
        String seen = forward("/api/mobile/explore/v1/article-feed", rawQuery, null);

        assertThat(seen).isEqualTo("/api/mobile/explore/v1/article-feed?" + rawQuery);
        assertThat(seen).doesNotContain("%252B").doesNotContain("%252F").doesNotContain("%253D");
        assertThat(decodeQuery(seen)).isEqualTo("cursor=a+b/c=");
    }

    @Test
    @DisplayName("ASCII、多参数、空值、重复参数保持原顺序与原样")
    void forwardsPlainQueryUnchanged() {
        String rawQuery = "page=1&size=20&empty=&tag=a&tag=b&space=%20&plus=%2B";
        String seen = forward("/api/mall/v1/goods", rawQuery, null);

        assertThat(seen).isEqualTo("/api/mall/v1/goods?" + rawQuery);
        assertThat(seen).doesNotContain("%25");
    }

    @Test
    @DisplayName("无查询串时不追加问号")
    void forwardsWithoutQuery() {
        String seen = forward("/api/comm/v1/groups", null, null);

        assertThat(seen).isEqualTo("/api/comm/v1/groups");
        assertThat(seen).doesNotContain("?");
    }

    @Test
    @DisplayName("路径中的编码字符按原始编码透传（%2F 不被还原为路径分隔符）")
    void forwardsEncodedPathUnchanged() {
        String rawQuery = "keyword=%E5%86%AC%E5%A4%A9";
        String seen = forward("/api/comm/v1/groups/a%2Fb/%25x", rawQuery, null);

        assertThat(seen).isEqualTo("/api/comm/v1/groups/a%2Fb/%25x?" + rawQuery);
        assertThat(seen).doesNotContain("/a/b/");
    }

    @Test
    @DisplayName("存在路径重写时，重写结果仍保持原始编码语义")
    void forwardsRewrittenPathKeepingRawEncoding() {
        RewritePath rewritePath = RewritePath.builder()
                .pattern("^/api/mobile/explore/(.*)$")
                .replacement("/$1")
                .build();
        String seen = forward("/api/mobile/explore/v1/groups/a%2Fb", "keyword=%E5%86%AC%E5%A4%A9", rewritePath);

        assertThat(seen).isEqualTo("/v1/groups/a%2Fb?keyword=%E5%86%AC%E5%A4%A9");
    }

    @Test
    @DisplayName("重写规则产出非法 URI 时返回校验错误而非 500")
    void rejectsIllegalUriFromRewrite() {
        RewritePath rewritePath = RewritePath.builder()
                .pattern("^/api/(.*)$")
                .replacement("/$1 含空格")
                .build();
        MockServerWebExchange exchange = exchange("/api/comm/v1/groups");
        RouteDefinition definition = definition(rewritePath);

        assertThatThrownBy(() -> forwarder.forward(exchange, compiled(definition), definition.getTarget(), null,
                "req-illegal").block(Duration.ofSeconds(10)))
                .isInstanceOf(SgwException.class)
                .hasFieldOrPropertyWithValue("errorCode", SgwErrorCode.VALIDATION_FAILED);
        assertThat(receivedUris).isEmpty();
    }

    @Test
    @DisplayName("透传既有请求头并写入 X-Request-Id，转发行为不变")
    void keepsHeadersAndRequestId() {
        MockServerWebExchange exchange = MockServerWebExchange.from(
                request("/api/comm/v1/groups?page=1")
                        .header("X-Client-Id", "iphone-capp")
                        .header("X-Client-Type", "MOBILE")
                        .build());
        RouteDefinition definition = definition(null);

        forwarder.forward(exchange, compiled(definition), definition.getTarget(), null, "req-1")
                .block(Duration.ofSeconds(10));

        assertThat(receivedUris).containsExactly("/api/comm/v1/groups?page=1");
        Map<String, String> headers = receivedHeaders.get(0);
        assertThat(headers).containsEntry("x-client-id", "iphone-capp")
                .containsEntry("x-client-type", "MOBILE")
                .containsEntry("x-request-id", "req-1")
                // 上游 host 头由客户端按目标地址重建，不透传原始 host
                .containsEntry("host", "127.0.0.1:" + upstream.port());
    }

    private String forward(String path, String rawQuery, RewritePath rewritePath) {
        MockServerWebExchange exchange = exchange(rawQuery == null ? path : path + "?" + rawQuery);
        RouteDefinition definition = definition(rewritePath);
        forwarder.forward(exchange, compiled(definition), definition.getTarget(), null, "req-test")
                .block(Duration.ofSeconds(10));
        assertThat(receivedUris).hasSize(1);
        return receivedUris.get(0);
    }

    private MockServerWebExchange exchange(String pathWithQuery) {
        return MockServerWebExchange.from(request(pathWithQuery).build());
    }

    /**
     * 以已解析 URI 构造请求，保证 exchange 内的 rawPath/rawQuery 与入参逐字节一致
     * （{@code MockServerHttpRequest.get(String)} 会把入参当作模板再次编码）。
     */
    private MockServerHttpRequest.BaseBuilder<?> request(String pathWithQuery) {
        return MockServerHttpRequest.method(HttpMethod.GET, URI.create(pathWithQuery));
    }

    private RouteDefinition definition(RewritePath rewritePath) {
        RouteTarget target = RouteTarget.builder()
                .type(RouteTargetType.HTTP)
                .uri("http://127.0.0.1:" + upstream.port())
                .build();
        return RouteDefinition.builder()
                .routeCode("test-route")
                .enabled(true)
                .target(target)
                .transform(RouteTransform.builder()
                        .rewritePath(rewritePath)
                        .headersToAdd(new LinkedHashMap<>())
                        .headersToRemove(new ArrayList<>())
                        .build())
                .build();
    }

    private CompiledRoute compiled(RouteDefinition definition) {
        return new CompiledRoute(definition, List.of(), List.of(), List.of(), null);
    }

    /** 模拟上游一次解码后的查询串，用于确认编码层级只有一层 */
    private String decodeQuery(String rawUri) {
        int index = rawUri.indexOf('?');
        String rawQuery = index < 0 ? "" : rawUri.substring(index + 1);
        return java.net.URLDecoder.decode(rawQuery, java.nio.charset.StandardCharsets.UTF_8);
    }

    private Map<String, String> collectHeaders(HttpServerRequest request) {
        Map<String, String> headers = new LinkedHashMap<>();
        request.requestHeaders().forEach(entry -> headers.put(entry.getKey().toLowerCase(java.util.Locale.ROOT),
                entry.getValue()));
        return headers;
    }

}
