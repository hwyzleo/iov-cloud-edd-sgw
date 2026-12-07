package net.hwyz.iov.cloud.edd.sgw.infrastructure.security;

import net.hwyz.iov.cloud.edd.sgw.common.Json;
import net.hwyz.iov.cloud.edd.sgw.common.SgwErrorCode;
import net.hwyz.iov.cloud.edd.sgw.common.SgwException;
import net.hwyz.iov.cloud.edd.sgw.config.SgwProperties;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.mockito.junit.jupiter.MockitoSettings;
import org.mockito.quality.Strictness;
import org.springframework.data.redis.core.ReactiveStringRedisTemplate;
import org.springframework.data.redis.core.ReactiveValueOperations;
import org.springframework.http.HttpMethod;
import org.springframework.http.server.reactive.ServerHttpRequest;
import org.springframework.mock.http.server.reactive.MockServerHttpRequest;
import reactor.core.publisher.Mono;

import java.net.URI;
import java.time.Duration;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 数据面 APP 请求验签测试（EDD-SGW-DSN-CR-005 §12.4）。
 *
 * @author hwyz_leo
 */
@ExtendWith(MockitoExtension.class)
@MockitoSettings(strictness = Strictness.LENIENT)
class AppSignatureVerifierTest {

    private static final String APP_ID = "app-1";

    private static final String SECRET = "app-secret";

    private static final String PATH = "/api/mobile/pay/v1/orders";

    @Mock
    private AppKeyStore keyStore;

    @Mock
    private ReactiveStringRedisTemplate redisTemplate;

    @Mock
    private ReactiveValueOperations<String, String> valueOperations;

    private SgwProperties properties;

    private AppSignatureVerifier verifier;

    @BeforeEach
    void setUp() {
        properties = new SgwProperties();
        properties.getSecurity().getApp().setClockSkewSeconds(60);
        properties.getSecurity().getApp().setNonceTtlSeconds(120);
        when(redisTemplate.opsForValue()).thenReturn(valueOperations);
        when(valueOperations.setIfAbsent(anyString(), anyString(), any(Duration.class))).thenReturn(Mono.just(true));
        when(keyStore.findSecret(APP_ID)).thenReturn(Mono.just(
                new AppKeyClient.AppKeySecret(APP_ID, SECRET, 1, null)));
        when(keyStore.refreshAfterMismatch(APP_ID)).thenReturn(Mono.empty());
        verifier = new AppSignatureVerifier(properties, keyStore, redisTemplate);
    }

    @Test
    @DisplayName("签名串覆盖查询参数：按参数名（同名再按值）字典序规范化")
    void canonicalQuerySortsByNameAndValue() {
        assertThat(AppSignatureVerifier.canonicalQuery("b=2&a=1&a=0")).isEqualTo("a=0&a=1&b=2");
        assertThat(AppSignatureVerifier.canonicalQuery("region=cn")).isEqualTo("region=cn");
        assertThat(AppSignatureVerifier.canonicalQuery("")).isEmpty();
        assertThat(AppSignatureVerifier.canonicalQuery(null)).isEmpty();
        assertThat(AppSignatureVerifier.canonicalQuery("flag")).isEqualTo("flag=");
    }

    @Test
    @DisplayName("空体摘要固定为 sha256(\"\")")
    void emptyBodyHash() {
        assertThat(AppSignatureVerifier.bodyHash(new byte[0])).isEqualTo(Json.sha256(""));
        assertThat(AppSignatureVerifier.bodyHash(null))
                .isEqualTo("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    }

    @Test
    @DisplayName("合法签名通过并返回 AppId，nonce 使用独立 APP 键空间")
    void validSignaturePasses() {
        String timestamp = String.valueOf(System.currentTimeMillis());
        String nonce = "nonce-1";
        String uri = PATH + "?b=2&a=1";
        ServerHttpRequest request = signedRequest(uri, timestamp, nonce);

        String appId = verifier.verify(request, new byte[0]).block();

        assertThat(appId).isEqualTo(APP_ID);
        ArgumentCaptor<String> key = ArgumentCaptor.forClass(String.class);
        verify(valueOperations).setIfAbsent(key.capture(), anyString(), any(Duration.class));
        assertThat(key.getValue()).isEqualTo("sgw:app:nonce:" + APP_ID + ":" + nonce);
    }

    @Test
    @DisplayName("缺少签名头返回 SGW-401002")
    void missingHeadersRejected() {
        ServerHttpRequest request = MockServerHttpRequest.get(PATH).build();

        assertThatThrownBy(() -> verifier.verify(request, new byte[0]).block())
                .isInstanceOf(AppSignatureException.class)
                .extracting(error -> ((SgwException) error).errorCode())
                .isEqualTo(SgwErrorCode.APP_SIGNATURE_INVALID);
    }

    @Test
    @DisplayName("未知 AppId 返回 SGW-401002")
    void unknownAppIdRejected() {
        when(keyStore.findSecret("absent")).thenReturn(Mono.empty());
        ServerHttpRequest request = signedRequest(PATH, String.valueOf(System.currentTimeMillis()), "n-1", "absent");

        assertThatThrownBy(() -> verifier.verify(request, new byte[0]).block())
                .isInstanceOf(AppSignatureException.class)
                .extracting(error -> ((AppSignatureException) error).rejectReason())
                .isEqualTo(RejectReason.INVALID_APP_SIGNATURE);
    }

    @Test
    @DisplayName("时间戳超出窗口返回 SGW-401002")
    void timestampOutOfWindowRejected() {
        long timestamp = System.currentTimeMillis() - 120_000;
        ServerHttpRequest request = signedRequest(PATH, String.valueOf(timestamp), "n-1");

        assertThatThrownBy(() -> verifier.verify(request, new byte[0]).block())
                .isInstanceOf(AppSignatureException.class)
                .extracting(error -> ((SgwException) error).errorCode())
                .isEqualTo(SgwErrorCode.APP_SIGNATURE_INVALID);
    }

    @Test
    @DisplayName("签名不匹配返回 SGW-401002")
    void signatureMismatchRejected() {
        ServerHttpRequest request = signedRequest(PATH + "?a=1", String.valueOf(System.currentTimeMillis()),
                "n-1", APP_ID, SECRET + "-wrong");

        assertThatThrownBy(() -> verifier.verify(request, new byte[0]).block())
                .isInstanceOf(AppSignatureException.class)
                .extracting(error -> ((SgwException) error).errorCode())
                .isEqualTo(SgwErrorCode.APP_SIGNATURE_INVALID);
    }

    @Test
    @DisplayName("请求体被篡改时签名不匹配")
    void tamperedBodyRejected() {
        ServerHttpRequest request = signedRequest(PATH, String.valueOf(System.currentTimeMillis()), "n-1");

        assertThatThrownBy(() -> verifier.verify(request, "{\"amount\":1}".getBytes()).block())
                .isInstanceOf(AppSignatureException.class)
                .extracting(error -> ((SgwException) error).errorCode())
                .isEqualTo(SgwErrorCode.APP_SIGNATURE_INVALID);
    }

    @Test
    @DisplayName("nonce 重放返回 APP_SIGNATURE_REPLAYED")
    void replayedNonceRejected() {
        when(valueOperations.setIfAbsent(anyString(), anyString(), any(Duration.class))).thenReturn(Mono.just(false));
        ServerHttpRequest request = signedRequest(PATH, String.valueOf(System.currentTimeMillis()), "n-1");

        assertThatThrownBy(() -> verifier.verify(request, new byte[0]).block())
                .isInstanceOf(AppSignatureException.class)
                .extracting(error -> ((AppSignatureException) error).rejectReason())
                .isEqualTo(RejectReason.APP_SIGNATURE_REPLAYED);
    }

    @Test
    @DisplayName("Redis 不可用时 fail-closed 返回 SGW-503001")
    void replayStoreUnavailableFailsClosed() {
        when(valueOperations.setIfAbsent(anyString(), anyString(), any(Duration.class)))
                .thenReturn(Mono.error(new IllegalStateException("redis down")));
        ServerHttpRequest request = signedRequest(PATH, String.valueOf(System.currentTimeMillis()), "n-1");

        assertThatThrownBy(() -> verifier.verify(request, new byte[0]).block())
                .isInstanceOf(SgwException.class)
                .extracting(error -> ((SgwException) error).errorCode())
                .isEqualTo(SgwErrorCode.UPSTREAM_UNAVAILABLE);
    }

    @Test
    @DisplayName("Secret 原地轮换：失配后主动刷新一次并用新 Secret 重试成功")
    void rotatedSecretAcceptedAfterMismatchRefresh() {
        String rotated = "rotated-secret";
        when(keyStore.refreshAfterMismatch(APP_ID)).thenReturn(Mono.just(
                new AppKeyClient.AppKeySecret(APP_ID, rotated, 2, null)));
        String timestamp = String.valueOf(System.currentTimeMillis());
        String nonce = "nonce-rotate";
        ServerHttpRequest request = signedRequest(PATH, timestamp, nonce, APP_ID, rotated);

        String appId = verifier.verify(request, new byte[0]).block();

        assertThat(appId).isEqualTo(APP_ID);
        verify(keyStore).refreshAfterMismatch(APP_ID);
    }

    @Test
    @DisplayName("失配且刷新未拿到新 Secret 时仍返回 SGW-401002")
    void mismatchWithoutRotationRejected() {
        when(keyStore.refreshAfterMismatch(APP_ID)).thenReturn(Mono.empty());
        String timestamp = String.valueOf(System.currentTimeMillis());
        ServerHttpRequest request = signedRequest(PATH, timestamp, "nonce-bad", APP_ID, "wrong-secret");

        assertThatThrownBy(() -> verifier.verify(request, new byte[0]).block())
                .isInstanceOf(AppSignatureException.class)
                .extracting(error -> ((SgwException) error).errorCode())
                .isEqualTo(SgwErrorCode.APP_SIGNATURE_INVALID);
    }

    private ServerHttpRequest signedRequest(String uri, String timestamp, String nonce) {
        return signedRequest(uri, timestamp, nonce, APP_ID, SECRET);
    }

    private ServerHttpRequest signedRequest(String uri, String timestamp, String nonce, String appId) {
        return signedRequest(uri, timestamp, nonce, appId, SECRET);
    }

    private ServerHttpRequest signedRequest(String uri, String timestamp, String nonce, String appId, String secret) {
        URI target = URI.create(uri);
        String canonical = AppSignatureVerifier.canonicalString(HttpMethod.GET.name(), target.getRawPath(),
                target.getRawQuery(), AppSignatureVerifier.bodyHash(new byte[0]), timestamp, nonce, appId);
        String signature = InternalHmacVerifier.hmacSha256Hex(secret, canonical);
        return MockServerHttpRequest.get(uri)
                .header(SgwHeaders.APP_ID, appId)
                .header(SgwHeaders.APP_TIMESTAMP, timestamp)
                .header(SgwHeaders.APP_NONCE, nonce)
                .header(SgwHeaders.APP_SIGNATURE, signature)
                .build();
    }

}
