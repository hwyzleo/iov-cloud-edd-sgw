package net.hwyz.iov.cloud.edd.sgw.infrastructure.security;

import lombok.extern.slf4j.Slf4j;
import net.hwyz.iov.cloud.edd.sgw.common.SgwErrorCode;
import net.hwyz.iov.cloud.edd.sgw.common.SgwException;
import net.hwyz.iov.cloud.edd.sgw.config.SgwProperties;
import org.springframework.data.redis.core.ReactiveStringRedisTemplate;
import org.springframework.http.server.reactive.ServerHttpRequest;
import org.springframework.stereotype.Component;
import reactor.core.publisher.Mono;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.stream.Collectors;

/**
 * 数据面 APP 请求签名验签（EDD-SGW-DSN-CR-005 §12.4）。
 * <p>
 * 与 {@link InternalHmacVerifier} 同构但完全隔离：独立头名（{@code X-App-*}）、独立密钥来源
 * （SEC-CIAM AppKey）、独立 nonce 键空间（{@code sgw:app:nonce:}）。
 * <p>
 * 签名串：{@code METHOD\nrawPath\ncanonicalQuery\nbodySha256\ntimestamp\nnonce\nappId}，
 * HMAC-SHA256 小写十六进制；{@code canonicalQuery} 按参数名（同名再按值）字典序排序后
 * 以 {@code k=v} 用 {@code &} 拼接，使用原始编码文本，避免服务端重编码改变签名输入。
 *
 * @author hwyz_leo
 */
@Slf4j
@Component
public class AppSignatureVerifier {

    /** 数据面 nonce 键前缀（与 admin / svc 键空间隔离） */
    static final String NONCE_KEY_PREFIX = "sgw:app:nonce:";

    private final SgwProperties properties;

    private final AppKeyStore keyStore;

    private final ReactiveStringRedisTemplate redisTemplate;

    public AppSignatureVerifier(SgwProperties properties, AppKeyStore keyStore,
                                ReactiveStringRedisTemplate redisTemplate) {
        this.properties = properties;
        this.keyStore = keyStore;
        this.redisTemplate = redisTemplate;
    }

    /**
     * 校验 APP 请求签名
     *
     * @param request 请求
     * @param body    已缓存的请求体字节（无体时为空数组）
     * @return 验签通过的 AppId
     */
    public Mono<String> verify(ServerHttpRequest request, byte[] body) {
        SgwProperties.App app = properties.getSecurity().getApp();
        String appId = header(request, app.getAppIdHeader());
        String timestamp = header(request, app.getTimestampHeader());
        String nonce = header(request, app.getNonceHeader());
        String signature = header(request, app.getSignatureHeader());
        if (appId == null || timestamp == null || nonce == null || signature == null) {
            log.warn("APP 请求缺少签名头: method={}, path={}, appId={}, timestamp={}, nonce={}, signature={}",
                    request.getMethod().name(), request.getURI().getRawPath(),
                    appId, timestamp, nonce, signature == null ? null : "present");
            return Mono.error(new AppSignatureException("缺少 APP 请求签名头", RejectReason.INVALID_APP_SIGNATURE));
        }
        long ts;
        try {
            ts = Long.parseLong(timestamp);
        } catch (NumberFormatException e) {
            return Mono.error(new AppSignatureException("APP 请求时间戳非法", RejectReason.INVALID_APP_SIGNATURE));
        }
        long window = app.getClockSkewSeconds() * 1000;
        if (Math.abs(System.currentTimeMillis() - ts) > window) {
            return Mono.error(new AppSignatureException("APP 请求时间戳超出允许窗口",
                    RejectReason.INVALID_APP_SIGNATURE));
        }
        String canonical = canonicalString(request.getMethod().name(), request.getURI().getRawPath(),
                request.getURI().getRawQuery(), bodyHash(body), timestamp, nonce, appId);
        return keyStore.findSecret(appId)
                .switchIfEmpty(Mono.error(new AppSignatureException("未知 AppId",
                        RejectReason.INVALID_APP_SIGNATURE)))
                .flatMap(entry -> verifyOrRefresh(request, app, appId, timestamp, nonce, signature, canonical,
                        entry.secret(), true));
    }

    /**
     * 验签；失配时按 SEC-CIAM 轮换契约主动刷新一次 Secret 并重试
     * <p>
     * SEC-CIAM 轮换为原地替换、旧 Secret 立即作废（SEC-CIAM-DSN-CR-010 §15.2），
     * 因此失配不能直接判定为非法签名：先触发一次带冷却的强制刷新，新 Secret 命中即放行。
     *
     * @param request      请求
     * @param app          配置
     * @param appId        AppId
     * @param timestamp    时间戳
     * @param nonce        nonce
     * @param signature    请求签名
     * @param canonical    签名串
     * @param secret       本次使用的 Secret
     * @param allowRefresh 是否允许失配后刷新重试
     * @return AppId
     */
    private Mono<String> verifyOrRefresh(ServerHttpRequest request, SgwProperties.App app, String appId,
                                         String timestamp, String nonce, String signature, String canonical,
                                         String secret, boolean allowRefresh) {
        String expected = InternalHmacVerifier.hmacSha256Hex(secret, canonical);
        if (MessageDigest.isEqual(expected.getBytes(StandardCharsets.UTF_8),
                signature.toLowerCase(Locale.ROOT).getBytes(StandardCharsets.UTF_8))) {
            return consumeNonce(request, app, appId, nonce);
        }
        log.warn("APP 请求签名不匹配: appId={}, method={}, path={}, timestamp={}, nonce={}, 密钥指纹={}",
                appId, request.getMethod().name(), request.getURI().getRawPath(), timestamp, nonce,
                InternalHmacVerifier.fingerprint(secret));
        if (!allowRefresh) {
            return Mono.error(new AppSignatureException("APP 请求签名无效", RejectReason.INVALID_APP_SIGNATURE));
        }
        return keyStore.refreshAfterMismatch(appId)
                .flatMap(entry -> {
                    if (entry.secret().equals(secret)) {
                        return Mono.error(new AppSignatureException("APP 请求签名无效",
                                RejectReason.INVALID_APP_SIGNATURE));
                    }
                    return verifyOrRefresh(request, app, appId, timestamp, nonce, signature, canonical,
                            entry.secret(), false);
                })
                .switchIfEmpty(Mono.error(new AppSignatureException("APP 请求签名无效",
                        RejectReason.INVALID_APP_SIGNATURE)));
    }

    private Mono<String> consumeNonce(ServerHttpRequest request, SgwProperties.App app, String appId, String nonce) {
        String nonceKey = NONCE_KEY_PREFIX + appId + ":" + nonce;
        return redisTemplate.opsForValue()
                .setIfAbsent(nonceKey, "1", Duration.ofSeconds(app.getNonceTtlSeconds()))
                .map(acquired -> {
                    if (Boolean.FALSE.equals(acquired)) {
                        throw new AppSignatureException("APP 请求已被重放", RejectReason.APP_SIGNATURE_REPLAYED);
                    }
                    log.debug("APP 请求签名校验通过: appId={}, path={}", appId, request.getURI().getRawPath());
                    return appId;
                })
                .onErrorMap(error -> {
                    if (error instanceof SgwException) {
                        return error;
                    }
                    log.error("APP 请求防重放不可用: appId={}, path={}, 原因: {}",
                            appId, request.getURI().getRawPath(), error.toString());
                    return new SgwException(SgwErrorCode.UPSTREAM_UNAVAILABLE, "APP 请求防重放不可用", error);
                });
    }

    private String header(ServerHttpRequest request, String name) {
        String value = request.getHeaders().getFirst(name);
        if (value == null) {
            return null;
        }
        String trimmed = value.trim();
        return trimmed.isEmpty() ? null : trimmed;
    }

    /**
     * 构造签名串
     *
     * @param method        请求方法（大写）
     * @param rawPath       原始路径
     * @param rawQuery      原始 query（不含 {@code ?}）
     * @param bodyHash      请求体摘要
     * @param timestamp     时间戳
     * @param nonce         随机数
     * @param appId         AppId
     * @return 签名串
     */
    static String canonicalString(String method, String rawPath, String rawQuery, String bodyHash,
                                  String timestamp, String nonce, String appId) {
        return method + "\n"
                + (rawPath == null ? "" : rawPath) + "\n"
                + canonicalQuery(rawQuery) + "\n"
                + bodyHash + "\n"
                + timestamp + "\n"
                + nonce + "\n"
                + appId;
    }

    /**
     * 规范化 query：按参数名（同名再按值）字典序排序后 {@code k=v} 拼接
     *
     * @param rawQuery 原始 query
     * @return 规范化 query，无参数时为空串
     */
    static String canonicalQuery(String rawQuery) {
        if (rawQuery == null || rawQuery.isEmpty()) {
            return "";
        }
        List<String[]> pairs = new ArrayList<>();
        for (String segment : rawQuery.split("&", -1)) {
            if (segment.isEmpty()) {
                continue;
            }
            int separator = segment.indexOf('=');
            String name = separator < 0 ? segment : segment.substring(0, separator);
            String value = separator < 0 ? "" : segment.substring(separator + 1);
            pairs.add(new String[]{name, value});
        }
        pairs.sort(Comparator.comparing((String[] pair) -> pair[0]).thenComparing(pair -> pair[1]));
        return pairs.stream().map(pair -> pair[0] + "=" + pair[1]).collect(Collectors.joining("&"));
    }

    /**
     * 请求体摘要（对原始字节求 SHA-256）
     *
     * @param body 请求体字节，可为 null
     * @return 小写十六进制摘要
     */
    static String bodyHash(byte[] body) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            return HexFormat.of().formatHex(digest.digest(body == null ? new byte[0] : body));
        } catch (Exception e) {
            throw new IllegalStateException("SHA-256 不可用", e);
        }
    }

}
