package net.hwyz.iov.cloud.edd.sgw.infrastructure.security;

import lombok.extern.slf4j.Slf4j;
import net.hwyz.iov.cloud.edd.sgw.common.SgwErrorCode;
import net.hwyz.iov.cloud.edd.sgw.common.SgwException;
import net.hwyz.iov.cloud.edd.sgw.config.SgwProperties;
import net.hwyz.iov.cloud.edd.sgw.infrastructure.security.AppKeyClient.AppKeySecret;
import org.springframework.stereotype.Component;
import reactor.core.publisher.Mono;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * AppKey 本地缓存（EDD-SGW-DSN-CR-005 §12.3）。
 * <p>
 * 对齐 SEC-CIAM-DSN-CR-010 实际契约（按 AppId 单条查询）：
 * <ul>
 *   <li>正缓存：刷新间隔内命中；到期或未命中时查询 SEC-CIAM，成功后整体替换该 AppId 条目；</li>
 *   <li>负缓存：不存在/过期/吊销等确定性“无可用密钥”结果短期缓存，避免公网伪造 AppId 放大 SEC-CIAM 压力；</li>
 *   <li>签名失配主动刷新：Secret 原地轮换后旧 Secret 立即作废，验签失配时按冷却窗口强制刷新一次并重试，
 *       使新 Secret 在首个请求即可用，而不是等待完整刷新周期；</li>
 *   <li>查询失败：在容忍时限内继续使用旧缓存，超过时限 fail-closed（{@code SGW-503001}）。</li>
 * </ul>
 * 正/负缓存均为有界 LRU，防止伪造 AppId 造成内存无限增长。
 *
 * @author hwyz_leo
 */
@Slf4j
@Component
public class AppKeyStore {

    private final AppKeyClient client;

    private final SgwProperties properties;

    private final Map<String, CachedKey> cache;

    private final Map<String, Long> negativeCache;

    private final Map<String, Mono<AppKeySecret>> inflight = new ConcurrentHashMap<>();

    public AppKeyStore(AppKeyClient client, SgwProperties properties) {
        this.client = client;
        this.properties = properties;
        int maxEntries = Math.max(1, properties.getSecurity().getApp().getCacheMaxEntries());
        this.cache = lru(maxEntries);
        this.negativeCache = lru(maxEntries);
    }

    /**
     * 查询 AppId 的活跃 Secret
     *
     * @param appId AppId
     * @return Secret；不存在/已过期/已吊销时为空
     */
    public Mono<AppKeySecret> findSecret(String appId) {
        long now = System.currentTimeMillis();
        Long negativeAt = negativeCache.get(appId);
        if (negativeAt != null && now - negativeAt < negativeCacheTtlMillis()) {
            return Mono.empty();
        }
        CachedKey cached = cache.get(appId);
        if (cached != null && now - cached.fetchedAt < refreshIntervalMillis()) {
            return Mono.just(cached.secret);
        }
        return load(appId);
    }

    /**
     * 验签失配后的主动刷新（带冷却窗口，避免被错误签名放大）
     *
     * @param appId AppId
     * @return 刷新后的 Secret；冷却中、不可用或未命中时为空
     */
    public Mono<AppKeySecret> refreshAfterMismatch(String appId) {
        CachedKey cached = cache.get(appId);
        if (cached == null) {
            return Mono.empty();
        }
        long now = System.currentTimeMillis();
        if (now - cached.lastMismatchRefreshAt < mismatchCooldownMillis()) {
            return Mono.empty();
        }
        cached.lastMismatchRefreshAt = now;
        return load(appId);
    }

    /**
     * 清空缓存（供测试使用）
     */
    public void clearCache() {
        cache.clear();
        negativeCache.clear();
        inflight.clear();
    }

    private Mono<AppKeySecret> load(String appId) {
        Mono<AppKeySecret> existing = inflight.get(appId);
        if (existing != null) {
            return existing;
        }
        Mono<AppKeySecret> loaded = client.findSecret(appId)
                .doOnNext(secret -> {
                    CachedKey previous = cache.get(appId);
                    CachedKey updated = new CachedKey(secret);
                    if (previous != null) {
                        // 保留失配刷新冷却时间戳，避免一次成功刷新后立即绕过冷却窗口
                        updated.lastMismatchRefreshAt = previous.lastMismatchRefreshAt;
                    }
                    cache.put(appId, updated);
                    negativeCache.remove(appId);
                    log.debug("AppKey 缓存已更新: appId={}, secretVersion={}", appId, secret.secretVersion());
                })
                .switchIfEmpty(Mono.defer(() -> {
                    cache.remove(appId);
                    negativeCache.put(appId, System.currentTimeMillis());
                    log.debug("AppKey 不可用（不存在/过期/吊销），已写入短期负缓存: appId={}", appId);
                    return Mono.empty();
                }))
                .onErrorResume(error -> fallback(appId, error))
                .cache();
        Mono<AppKeySecret> previous = inflight.putIfAbsent(appId, loaded);
        if (previous != null) {
            return previous;
        }
        return loaded.doFinally(signal -> inflight.remove(appId, loaded));
    }

    private Mono<AppKeySecret> fallback(String appId, Throwable error) {
        CachedKey cached = cache.get(appId);
        long now = System.currentTimeMillis();
        if (cached != null && now - cached.fetchedAt < staleDeadlineMillis()) {
            log.warn("AppKey 查询失败，在容忍时限内继续使用缓存密钥: appId={}, reason={}",
                    appId, error.toString());
            return Mono.just(cached.secret);
        }
        log.error("AppKey 查询失败且缓存已超出容忍时限，拒绝签名校验请求: appId={}, reason={}",
                appId, error.toString());
        return Mono.error(new SgwException(SgwErrorCode.UPSTREAM_UNAVAILABLE, "AppKey 服务不可用", error));
    }

    private long refreshIntervalMillis() {
        return properties.getSecurity().getApp().getKeyRefreshIntervalSeconds() * 1000;
    }

    private long staleDeadlineMillis() {
        return properties.getSecurity().getApp().getKeyStaleDeadlineSeconds() * 1000;
    }

    private long negativeCacheTtlMillis() {
        return properties.getSecurity().getApp().getNegativeCacheTtlSeconds() * 1000;
    }

    private long mismatchCooldownMillis() {
        return properties.getSecurity().getApp().getMismatchRefreshCooldownMillis();
    }

    private static <V> Map<String, V> lru(int maxEntries) {
        return Collections.synchronizedMap(new LinkedHashMap<>(16, 0.75f, true) {
            @Override
            protected boolean removeEldestEntry(Map.Entry<String, V> eldest) {
                return size() > maxEntries;
            }
        });
    }

    private static final class CachedKey {

        private final AppKeySecret secret;

        private final long fetchedAt;

        private volatile long lastMismatchRefreshAt;

        private CachedKey(AppKeySecret secret) {
            this.secret = secret;
            this.fetchedAt = System.currentTimeMillis();
        }

    }

}
