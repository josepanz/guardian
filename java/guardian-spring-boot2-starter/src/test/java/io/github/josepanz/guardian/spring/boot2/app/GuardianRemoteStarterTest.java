package io.github.josepanz.guardian.spring.boot2.app;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import io.github.josepanz.guardian.core.confirm.Dpop;
import io.github.josepanz.guardian.core.feed.RevocationFeed;
import io.github.josepanz.guardian.core.grs.Grs1;
import io.github.josepanz.guardian.core.grs.Grs1Key;
import io.github.josepanz.guardian.core.grs.Grs1Request;
import io.github.josepanz.guardian.core.token.AccessTokenSigner;
import io.github.josepanz.guardian.spring.boot2.GuardianAutoConfiguration;
import io.github.josepanz.guardian.spring.boot2.testing.StubServer;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.Date;
import java.util.UUID;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;

/**
 * Modo remoto por defecto del starter: api_key, basic y grs1 verificados por un auth-server
 * simulado (HttpServer del JDK), feed de revocaciones y verificación de {@code cnf}.
 */
@SpringBootTest(classes = TestApp.class)
@AutoConfigureMockMvc
class GuardianRemoteStarterTest {

  private static final String ISS = "https://auth.example.com";
  private static final String AUD = "api://orders";
  private static final String KEY =
      "gdn_live_00P9MVMcaXWHEX8yi_aEXyxpkgGu24G7gLNbX9arb9y9l1PdI6lUEtHs1wuoa_3kv2Kk";
  private static final String VERIFY = "/v1/credentials/verify";
  private static final byte[] HMAC = new byte[32];

  private static StubServer auth;
  private static ECKey signing;
  private static ECKey holder;
  private static volatile String verifyBody;
  private static volatile int verifyStatus = 200;
  private static volatile String lastVerifyBody = "";
  private static volatile String lastVerifyAuth = "";

  @Autowired private MockMvc mvc;
  @Autowired private RevocationFeed feed;

  @AfterAll
  static void stop() {
    auth.close();
  }

  private static String active(String type, int ttl) {
    return "{\"active\":true,\"type\":\""
        + type
        + "\",\"client_id\":\"svc-reports\",\"sub\":\"svc-reports\",\"tenant\":\"acme\","
        + "\"scopes\":[\"items:read\"],\"status\":\"active\",\"kid\":\"K1\",\"exp\":null,"
        + "\"cache_ttl\":"
        + ttl
        + "}";
  }

  /** El simulador responde con el tipo que le pidieron, como el servidor real. */
  private static String replyFor(String request) {
    if (verifyStatus != 200 || !verifyBody.startsWith("{\"active\":true")) {
      return verifyBody;
    }
    for (String t : new String[] {"api_key", "basic", "grs1"}) {
      if (request.startsWith("{\"type\":\"" + t + "\"")) {
        return verifyBody.replaceFirst("\"type\":\"[a-z_0-9]+\"", "\"type\":\"" + t + "\"");
      }
    }
    return verifyBody;
  }

  @DynamicPropertySource
  static void props(DynamicPropertyRegistry r) throws Exception {
    signing = new ECKeyGenerator(Curve.P_256).keyID("k1").algorithm(JWSAlgorithm.ES256).generate();
    holder = new ECKeyGenerator(Curve.P_256).generate();
    verifyBody = active("api_key", 60);
    auth =
        new StubServer()
            .on(
                "/jwks",
                q -> new StubServer.Reply(200, new JWKSet(signing.toPublicJWK()).toString()))
            .on(
                VERIFY,
                q -> {
                  lastVerifyBody = q.body;
                  lastVerifyAuth = q.headers.get("authorization");
                  return new StubServer.Reply(verifyStatus, replyFor(q.body));
                })
            .on(
                "/v1/credentials/revocations",
                q ->
                    new StubServer.Reply(
                        200,
                        "{\"events\":[{\"seq\":1,\"clientId\":\"otro\",\"kid\":null}],"
                            + "\"nextSince\":1}"))
            .start();
    r.add("guardian.issuer", () -> ISS);
    r.add("guardian.audience", () -> AUD);
    r.add("guardian.jwks.uri", () -> auth.url("/jwks"));
    r.add("guardian.credentials.verify-url", () -> auth.url(VERIFY));
    r.add("guardian.credentials.validator-client-id", () -> "rs-orders");
    r.add("guardian.credentials.validator-client-secret", () -> "secreto-falso");
    r.add("guardian.credentials.feed.enabled", () -> "true");
    r.add("guardian.credentials.feed.stream-enabled", () -> "false");
    r.add("guardian.credentials.feed.poll-interval-seconds", () -> "1");
    r.add("guardian.confirmation.dpop.memory-store", () -> "true");
    r.add("guardian.confirmation.dpop.public-base-url", () -> "https://api.example.com");
  }

  @Test
  void apiKeyVerificadaEnRemotoPorDefectoSeCacheaYEnviaLaCredencialDelRs() throws Exception {
    verifyBody = active("api_key", 60);
    verifyStatus = 200;
    mvc.perform(get("/items").header("x-api-key", KEY))
        .andExpect(status().isOk())
        .andExpect(content().string("items:svc-reports"));
    int hits = auth.hits(VERIFY);
    mvc.perform(get("/items").header("x-api-key", KEY)).andExpect(status().isOk());
    assertThat(auth.hits(VERIFY)).isEqualTo(hits); // la segunda salió de la caché
    assertThat(lastVerifyAuth).startsWith("Basic ");
  }

  private static String basicHeader(String id) {
    return "Basic "
        + Base64.getEncoder().encodeToString((id + ":gcs1_x").getBytes(StandardCharsets.UTF_8));
  }

  @Test
  void unaCredencialInactivaEs401YUnEmisorCaidoFallaCerradoCon503() throws Exception {
    try {
      verifyBody = "{\"active\":false}";
      mvc.perform(get("/items").header("Authorization", basicHeader("inactivo")))
          .andExpect(status().isUnauthorized());
      verifyStatus = 500;
      mvc.perform(get("/items").header("Authorization", basicHeader("caido")))
          .andExpect(status().isServiceUnavailable());
    } finally {
      verifyStatus = 200;
      verifyBody = active("api_key", 60);
    }
  }

  @Test
  void basicSeVerificaEnRemoto() throws Exception {
    verifyBody = active("basic", 30);
    String basic =
        Base64.getEncoder().encodeToString("svc-basic:gcs1_x".getBytes(StandardCharsets.UTF_8));
    mvc.perform(get("/items").header("Authorization", "Basic " + basic)).andExpect(status().isOk());
    assertThat(lastVerifyBody).contains("\"type\":\"basic\"");
    verifyBody = active("api_key", 60);
  }

  @Test
  void grs1ArmaElCanonicalConElCuerpoCrudoYNoLoEnvia() throws Exception {
    verifyBody = active("grs1", 0);
    byte[] body = "{\"secreto\":\"no-viaja\"}".getBytes(StandardCharsets.UTF_8);
    Grs1Request g =
        new Grs1Request(
            "POST",
            "/login",
            Collections.singletonList(new String[] {"Host", "api.example.com"}),
            body);
    Grs1.Signed s =
        Grs1.sign(
            Grs1Key.hmac(HMAC),
            "kid1",
            System.currentTimeMillis() / 1000L,
            g,
            Arrays.asList("host"));
    mvc.perform(
            post("/login")
                .header("Host", "api.example.com")
                .header("Authorization", s.authorization())
                .header("x-captcha-token", "x")
                .content(body))
        .andReturn(); // el controlador exige captcha: lo que importa es lo que viajó al auth-server
    assertThat(lastVerifyBody).contains(s.canonical().replace("\n", "\\n"));
    assertThat(lastVerifyBody).doesNotContain("no-viaja");
    verifyBody = active("api_key", 60);
  }

  @Test
  void elFeedDeRevocacionesQuedaActivoYAvanzaSuPosicion() throws Exception {
    long end = System.nanoTime() + java.util.concurrent.TimeUnit.SECONDS.toNanos(10);
    while (feed.position() < 1 && System.nanoTime() < end) {
      Thread.sleep(20);
    }
    assertThat(feed.position()).isEqualTo(1);
  }

  private String token(java.util.Map<String, Object> cnf) throws Exception {
    long now = System.currentTimeMillis() / 1000L;
    JWTClaimsSet.Builder b =
        new JWTClaimsSet.Builder()
            .issuer(ISS)
            .audience(AUD)
            .subject("user-1")
            .jwtID("j")
            .issueTime(new Date(now * 1000))
            .notBeforeTime(new Date(now * 1000))
            .expirationTime(new Date((now + 300) * 1000))
            .claim("tid", "t1")
            .claim("client_id", "c1")
            .claim("scope", "items:read")
            .claim("cnf", cnf);
    return new AccessTokenSigner(signing).sign(b.build());
  }

  private String proof(String token, String jti) throws Exception {
    SignedJWT jwt =
        new SignedJWT(
            new JWSHeader.Builder(JWSAlgorithm.ES256)
                .type(new JOSEObjectType("dpop+jwt"))
                .jwk(holder.toPublicJWK())
                .build(),
            new JWTClaimsSet.Builder()
                .claim("htm", "GET")
                .claim("htu", "https://api.example.com/items")
                .claim("iat", System.currentTimeMillis() / 1000L)
                .jwtID(jti)
                .claim("ath", Dpop.sha256B64u(token))
                .build());
    jwt.sign(new ECDSASigner(holder));
    return jwt.serialize();
  }

  @Test
  void unTokenConCnfJktYPruebaDpopValidaSeAceptaYSuReplayYLaFaltaNo() throws Exception {
    String t =
        token(
            Collections.<String, Object>singletonMap("jkt", holder.computeThumbprint().toString()));
    String p = proof(t, UUID.randomUUID().toString());
    mvc.perform(get("/items").header("Authorization", "DPoP " + t).header("DPoP", p))
        .andExpect(status().isOk());
    mvc.perform(get("/items").header("Authorization", "DPoP " + t).header("DPoP", p))
        .andExpect(status().isUnauthorized());
    mvc.perform(get("/items").header("Authorization", "Bearer " + t))
        .andExpect(status().isUnauthorized());
  }

  @Test
  void unTokenConCnfX5tSeRechazaSiMtlsNoEstaHabilitado() throws Exception {
    String t = token(Collections.<String, Object>singletonMap("x5t#S256", "thumb"));
    mvc.perform(get("/items").header("Authorization", "Bearer " + t))
        .andExpect(status().isUnauthorized());
  }

  private static final String[] BASE = {
    "guardian.credentials.validator-client-id=rs",
    "guardian.credentials.validator-client-secret=secreto-falso",
  };

  private ApplicationContextRunner runner(String... props) {
    return new ApplicationContextRunner()
        .withConfiguration(AutoConfigurations.of(GuardianAutoConfiguration.class))
        .withPropertyValues(BASE)
        .withPropertyValues(props);
  }

  @Test
  void elModoRemotoSinUrlNiOtroModoNoArrancaYConUrlRegistraLosTresTipos() {
    runner().run(ctx -> assertThat(ctx).hasFailed());
    runner("guardian.credentials.verify-url=https://auth.example.com/v1/credentials/verify")
        .run(
            ctx -> {
              assertThat(ctx).hasNotFailed();
              assertThat(
                      ctx
                          .getBeansOfType(
                              io.github.josepanz.guardian.core.pipeline.CredentialVerifier.class)
                          .values()
                          .stream()
                          .map(v -> v.type())
                          .sorted()
                          .toArray())
                  .contains("api_key", "basic", "grs1");
            });
  }

  @Test
  void rechazaUnaUrlHttpFueraDeLoopbackYUnModoInvalido() {
    runner("guardian.credentials.verify-url=http://auth.example.com/v1/credentials/verify")
        .run(ctx -> assertThat(ctx).hasFailed());
    runner(
            "guardian.credentials.mode=otro",
            "guardian.credentials.verify-url=https://auth.example.com/v1/credentials/verify")
        .run(ctx -> assertThat(ctx).hasFailed());
  }

  @Test
  void losModosLocalesSoloAplicanConModeLocal() {
    runner(
            "guardian.credentials.verify-url=https://auth.example.com/v1/credentials/verify",
            "guardian.grs1.enabled=true",
            "guardian.grs1.memory-nonce-store=true")
        .run(
            ctx -> {
              assertThat(ctx).hasFailed();
              assertThat(ctx.getStartupFailure()).hasStackTraceContaining("mode=local");
            });
    runner("guardian.credentials.mode=local", "guardian.api-key.enabled=true")
        .run(ctx -> assertThat(ctx).hasFailed()); // local sin master keys: fallo cerrado
  }
}
