package io.github.josepanz.guardian.client;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.github.josepanz.guardian.client.testing.MutableClock;
import io.github.josepanz.guardian.client.testing.StubServer;
import io.github.josepanz.guardian.core.grs.Grs1Key;
import io.github.josepanz.guardian.core.grs.Grs1Request;
import io.github.josepanz.guardian.core.grs.Grs1Verifier;
import io.github.josepanz.guardian.core.grs.MemoryNonceStore;
import io.github.josepanz.guardian.core.http.HttpReply;
import io.github.josepanz.guardian.core.http.UrlConnectionTransport;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import okhttp3.MediaType;
import okhttp3.OkHttpClient;
import okhttp3.Request;
import okhttp3.RequestBody;
import okhttp3.Response;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

class GuardianClientTest {

  private static final byte[] HMAC = new byte[32];
  private StubServer server;
  private final AtomicInteger tokenCalls = new AtomicInteger();
  private final AtomicReference<String> tokenReply = new AtomicReference<String>();
  private final AtomicInteger apiCalls = new AtomicInteger();
  private final AtomicReference<Integer> apiStatus = new AtomicReference<Integer>(200);
  private final MutableClock clock = new MutableClock(1_700_000_000_000L);
  private final UrlConnectionTransport http = new UrlConnectionTransport();

  @BeforeEach
  void setUp() {
    Arrays.fill(HMAC, (byte) 3);
    tokenReply.set("{\"access_token\":\"tok-1\",\"token_type\":\"Bearer\",\"expires_in\":300}");
    server =
        new StubServer()
            .on(
                "/oauth2/token",
                r -> {
                  int n = tokenCalls.incrementAndGet();
                  try {
                    Thread.sleep(50); // ventana para que se junten los hilos
                  } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                  }
                  return new StubServer.Reply(200, tokenReply.get().replace("tok-1", "tok-" + n));
                })
            .on(
                "/api",
                r -> {
                  apiCalls.incrementAndGet();
                  return new StubServer.Reply(apiStatus.get(), "{}");
                })
            .start();
  }

  @AfterEach
  void tearDown() {
    server.close();
  }

  private ClientCredentialsAuth cc(String scope) {
    return new ClientCredentialsAuth(
        http,
        URI.create(server.url("/oauth2/token")),
        "svc a",
        "gcs1_sec/ret".getBytes(StandardCharsets.UTF_8),
        scope,
        clock,
        30);
  }

  @Test
  void basicApiKeyBearerYNoneDecoranLosHeaders() {
    GuardianHttpClient c =
        new GuardianHttpClient(new BasicAuth("c1", "gcs1_x".getBytes(StandardCharsets.UTF_8)));
    c.get(URI.create(server.url("/api")));
    assertThat(server.last().headers.get("authorization")).isEqualTo("Basic YzE6Z2NzMV94");
    new GuardianHttpClient(new ApiKeyAuth("gdn_live_k".getBytes(StandardCharsets.UTF_8)))
        .get(URI.create(server.url("/api")));
    assertThat(server.last().headers.get("x-api-key")).isEqualTo("gdn_live_k");
    new GuardianHttpClient(new BearerAuth(() -> "abc")).get(URI.create(server.url("/api")));
    assertThat(server.last().headers.get("authorization")).isEqualTo("Bearer abc");
    new GuardianHttpClient(new NoAuth()).get(URI.create(server.url("/api")));
    assertThat(server.last().headers)
        .doesNotContainKey("authorization")
        .doesNotContainKey("x-api-key");
  }

  @Test
  void compositeAplicaTodasEnOrden() {
    AuthStrategy s =
        new CompositeAuth(
            new ApiKeyAuth("k".getBytes(StandardCharsets.UTF_8)), new BearerAuth(() -> "t"));
    new GuardianHttpClient(s).get(URI.create(server.url("/api")));
    assertThat(server.last().headers.get("x-api-key")).isEqualTo("k");
    assertThat(server.last().headers.get("authorization")).isEqualTo("Bearer t");
  }

  @Test
  void clientCredentialsPideElTokenUnaVezLoCacheaYEnviaScopeYBasic() {
    ClientCredentialsAuth a = cc("items:read orders:*");
    assertThat(a.accessToken()).isEqualTo("tok-1");
    assertThat(a.accessToken()).isEqualTo("tok-1");
    assertThat(tokenCalls.get()).isEqualTo(1);
    String body = "";
    StubServer.Seen last = server.last();
    assertThat(last.body)
        .contains("grant_type=client_credentials")
        .contains("scope=items%3Aread+orders%3A*");
    assertThat(last.headers.get("authorization")).startsWith("Basic ");
    assertThat(
            new String(
                java.util.Base64.getDecoder()
                    .decode(last.headers.get("authorization").substring(6)),
                StandardCharsets.UTF_8))
        .isEqualTo("svc+a:gcs1_sec%2Fret");
  }

  @Test
  void renuevaAntesDelVencimiento() {
    ClientCredentialsAuth a = cc(null);
    a.accessToken();
    clock.advanceSeconds(269);
    assertThat(a.accessToken()).isEqualTo("tok-1");
    clock.advanceSeconds(2); // dentro del skew de 30 s
    assertThat(a.accessToken()).isEqualTo("tok-2");
  }

  @Test
  void elRefreshEsSingleFlightConHilosConcurrentes() throws Exception {
    final ClientCredentialsAuth a = cc(null);
    int n = 20;
    ExecutorService pool = Executors.newFixedThreadPool(n);
    final CountDownLatch go = new CountDownLatch(1);
    List<Future<String>> fs = new ArrayList<Future<String>>();
    for (int i = 0; i < n; i++) {
      fs.add(
          pool.submit(
              new Callable<String>() {
                @Override
                public String call() throws Exception {
                  go.await();
                  return a.accessToken();
                }
              }));
    }
    go.countDown();
    for (Future<String> f : fs) {
      assertThat(f.get()).isEqualTo("tok-1");
    }
    pool.shutdownNow();
    assertThat(tokenCalls.get()).isEqualTo(1);
  }

  @Test
  void unFalloDelEndpointNoSeCacheaYSeReintentaDespues() {
    tokenReply.set("no es json");
    ClientCredentialsAuth a = cc(null);
    assertThatThrownBy(a::accessToken)
        .isInstanceOf(io.github.josepanz.guardian.core.GuardianException.class);
    tokenReply.set("{\"access_token\":\"tok-1\",\"token_type\":\"Bearer\",\"expires_in\":300}");
    assertThat(a.accessToken()).startsWith("tok-");
  }

  @Test
  void unTokenRechazadoCon401SeInvalidaYSeReintentaUnaVez() {
    apiStatus.set(401);
    GuardianHttpClient c = new GuardianHttpClient(cc(null));
    HttpReply r = c.get(URI.create(server.url("/api")));
    assertThat(r.status()).isEqualTo(401);
    assertThat(apiCalls.get()).isEqualTo(2); // una vez y un único reintento
    assertThat(tokenCalls.get()).isEqualTo(2);
  }

  private void assertVerifiable(StubServer.Seen seen, byte[] body) {
    List<String[]> headers = new ArrayList<String[]>();
    for (Map.Entry<String, String> e : seen.headers.entrySet()) {
      headers.add(new String[] {e.getKey(), e.getValue()});
    }
    Grs1Request req = new Grs1Request(seen.method, seen.uri, headers, body);
    new Grs1Verifier(
            Collections.singletonMap("kid1", Grs1Key.hmac(HMAC)), 300, new MemoryNonceStore())
        .verify(req, seen.headers.get("authorization"), clock.millis() / 1000L);
  }

  @Test
  void grs1FirmaConElCoreYElServidorLaVerifica() {
    GuardianHttpClient c =
        new GuardianHttpClient(new Grs1Auth("kid1", Grs1Key.hmac(HMAC), clock, "content-type"));
    byte[] body = "{\"a\":1}".getBytes(StandardCharsets.UTF_8);
    c.send(
        "POST",
        URI.create(server.url("/api?b=2&a=1")),
        Collections.singletonMap("Content-Type", "application/json"),
        body);
    assertThat(server.last().headers.get("authorization")).startsWith("GRS1-HMAC-SHA256 kid=kid1");
    assertVerifiable(server.last(), body);
  }

  @Test
  void elInterceptorOkHttpAplicaBearerYFirmaGrs1ConElCuerpo() throws Exception {
    OkHttpClient bearer =
        new OkHttpClient.Builder()
            .addInterceptor(new GuardianOkHttpInterceptor(new BearerAuth(() -> "ok-tok")))
            .build();
    Response r1 = bearer.newCall(new Request.Builder().url(server.url("/api")).build()).execute();
    r1.close();
    assertThat(server.last().headers.get("authorization")).isEqualTo("Bearer ok-tok");

    OkHttpClient signed =
        new OkHttpClient.Builder()
            .addInterceptor(
                new GuardianOkHttpInterceptor(
                    new Grs1Auth("kid1", Grs1Key.hmac(HMAC), clock, "content-type")))
            .build();
    byte[] body = "{\"z\":9}".getBytes(StandardCharsets.UTF_8);
    Response r2 =
        signed
            .newCall(
                new Request.Builder()
                    .url(server.url("/api?x=1"))
                    .post(RequestBody.create(MediaType.parse("application/json"), body))
                    .build())
            .execute();
    r2.close();
    assertThat(server.last().body).isEqualTo("{\"z\":9}");
    assertVerifiable(server.last(), body);
  }

  @Test
  void toStringNoExponeSecretos() {
    assertThat(new BasicAuth("c", "gcs1_topsecret".getBytes(StandardCharsets.UTF_8)).toString())
        .doesNotContain("topsecret");
    assertThat(cc(null).toString()).doesNotContain("sec/ret");
  }
}
