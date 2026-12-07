package net.hwyz.iov.cloud.edd.sgw.infrastructure.security;

import net.hwyz.iov.cloud.edd.sgw.common.SgwErrorCode;
import net.hwyz.iov.cloud.edd.sgw.common.SgwException;
import net.hwyz.iov.cloud.edd.sgw.config.SgwProperties;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import reactor.core.publisher.Mono;

import java.util.ArrayList;
import java.util.List;
import java.util.function.Function;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * AppKey 缓存刷新、轮换、吊销、负缓存与容忍时限测试（EDD-SGW-DSN-CR-005 §12.3）。
 * <p>
 * 对齐 SEC-CIAM-DSN-CR-010 实际契约：按 AppId 单条查询；轮换原地替换，旧 Secret 立即作废。
 *
 * @author hwyz_leo
 */
class AppKeyStoreTest {

    private final StubAppKeyClient client = new StubAppKeyClient();

    private SgwProperties properties(long refreshIntervalSeconds, long staleDeadlineSeconds) {
        SgwProperties properties = new SgwProperties();
        properties.getSecurity().getApp().setKeyRefreshIntervalSeconds(refreshIntervalSeconds);
        properties.getSecurity().getApp().setKeyStaleDeadlineSeconds(staleDeadlineSeconds);
        properties.getSecurity().getApp().setNegativeCacheTtlSeconds(10);
        properties.getSecurity().getApp().setMismatchRefreshCooldownMillis(10_000);
        properties.getSecurity().getApp().setCacheMaxEntries(100);
        return properties;
    }

    @Test
    @DisplayName("刷新间隔内命中本地缓存，不重复请求 SEC-CIAM")
    void cacheHitWithinRefreshInterval() {
        client.response = appId -> Mono.just(secret(appId, "secret-1"));
        AppKeyStore store = new AppKeyStore(client, properties(300, 3600));

        assertThat(store.findSecret("app-1").block().secret()).isEqualTo("secret-1");
        assertThat(store.findSecret("app-1").block().secret()).isEqualTo("secret-1");
        assertThat(client.calls()).isEqualTo(1);
    }

    @Test
    @DisplayName("刷新后可感知密钥轮换")
    void rotationPickedUpAfterRefresh() {
        client.response = appId -> Mono.just(secret(appId, "old-secret"));
        AppKeyStore store = new AppKeyStore(client, properties(0, 3600));

        assertThat(store.findSecret("app-1").block().secret()).isEqualTo("old-secret");
        client.response = appId -> Mono.just(secret(appId, "new-secret"));
        assertThat(store.findSecret("app-1").block().secret()).isEqualTo("new-secret");
    }

    @Test
    @DisplayName("验签失配后主动刷新可立即拿到轮换后的 Secret")
    void mismatchRefreshPicksUpRotation() {
        client.response = appId -> Mono.just(secret(appId, "old-secret"));
        AppKeyStore store = new AppKeyStore(client, properties(300, 3600));
        assertThat(store.findSecret("app-1").block().secret()).isEqualTo("old-secret");

        client.response = appId -> Mono.just(secret(appId, "new-secret"));
        assertThat(store.refreshAfterMismatch("app-1").block().secret()).isEqualTo("new-secret");
        assertThat(client.calls()).isEqualTo(2);
    }

    @Test
    @DisplayName("失配刷新受冷却窗口约束，避免错误签名放大 SEC-CIAM 压力")
    void mismatchRefreshCooldown() {
        client.response = appId -> Mono.just(secret(appId, "secret-1"));
        AppKeyStore store = new AppKeyStore(client, properties(300, 3600));
        store.findSecret("app-1").block();

        assertThat(store.refreshAfterMismatch("app-1").block()).isNotNull();
        assertThat(store.refreshAfterMismatch("app-1").block()).isNull();
        assertThat(client.calls()).isEqualTo(2);
    }

    @Test
    @DisplayName("不存在/已过期/已吊销写入短期负缓存，并移除正缓存")
    void notActiveUsesNegativeCache() {
        client.response = appId -> Mono.just(secret(appId, "secret-1"));
        AppKeyStore store = new AppKeyStore(client, properties(0, 3600));
        store.findSecret("app-1").block();

        client.response = appId -> Mono.empty();
        assertThat(store.findSecret("app-1").block()).isNull();
        assertThat(store.findSecret("app-1").block()).isNull();
        assertThat(client.calls()).isEqualTo(2);
    }

    @Test
    @DisplayName("拉取失败时在容忍时限内继续使用缓存密钥")
    void staleCacheUsableOnFetchFailure() {
        client.response = appId -> Mono.just(secret(appId, "secret-1"));
        AppKeyStore store = new AppKeyStore(client, properties(0, 3600));
        assertThat(store.findSecret("app-1").block().secret()).isEqualTo("secret-1");

        client.response = appId -> Mono.error(new IllegalStateException("SEC-CIAM down"));
        assertThat(store.findSecret("app-1").block().secret()).isEqualTo("secret-1");
    }

    @Test
    @DisplayName("缓存超出容忍时限且拉取失败时 fail-closed 返回 SGW-503001")
    void staleCacheExpiredFailsClosed() {
        client.response = appId -> Mono.just(secret(appId, "secret-1"));
        AppKeyStore store = new AppKeyStore(client, properties(0, 0));
        assertThat(store.findSecret("app-1").block().secret()).isEqualTo("secret-1");

        client.response = appId -> Mono.error(new IllegalStateException("SEC-CIAM down"));
        assertThatThrownBy(() -> store.findSecret("app-1").block())
                .isInstanceOf(SgwException.class)
                .extracting(error -> ((SgwException) error).errorCode())
                .isEqualTo(SgwErrorCode.UPSTREAM_UNAVAILABLE);
    }

    private static AppKeyClient.AppKeySecret secret(String appId, String secret) {
        return new AppKeyClient.AppKeySecret(appId, secret, 1, null);
    }

    private static final class StubAppKeyClient implements AppKeyClient {

        private Function<String, Mono<AppKeySecret>> response =
                appId -> Mono.just(secret(appId, "secret-1"));

        private final List<String> calls = new ArrayList<>();

        @Override
        public Mono<AppKeySecret> findSecret(String appId) {
            calls.add(appId);
            return response.apply(appId);
        }

        private int calls() {
            return calls.size();
        }

    }

}
