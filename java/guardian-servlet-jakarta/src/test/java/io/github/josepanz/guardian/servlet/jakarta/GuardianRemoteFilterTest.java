package io.github.josepanz.guardian.servlet.jakarta;

import static org.assertj.core.api.Assertions.assertThat;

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
import io.github.josepanz.guardian.core.confirm.Confirmation;
import io.github.josepanz.guardian.core.confirm.Dpop;
import io.github.josepanz.guardian.core.credverify.RemoteCredentialClient;
import io.github.josepanz.guardian.core.credverify.RemoteCredentialVerifier;
import io.github.josepanz.guardian.core.feed.RevocationFeed;
import io.github.josepanz.guardian.core.grs.Grs1;
import io.github.josepanz.guardian.core.grs.Grs1Key;
import io.github.josepanz.guardian.core.grs.Grs1Request;
import io.github.josepanz.guardian.core.grs.MemoryNonceStore;
import io.github.josepanz.guardian.core.http.UrlConnectionTransport;
import io.github.josepanz.guardian.core.jwks.RemoteJwkSource;
import io.github.josepanz.guardian.core.pipeline.BearerCredentialVerifier;
import io.github.josepanz.guardian.core.pipeline.CredentialPipeline;
import io.github.josepanz.guardian.core.pipeline.CredentialVerifier;
import io.github.josepanz.guardian.core.pipeline.DefaultPrincipalResolver;
import io.github.josepanz.guardian.core.pipeline.Extractors;
import io.github.josepanz.guardian.core.token.AccessTokenSigner;
import io.github.josepanz.guardian.servlet.jakarta.testing.StubServer;
import jakarta.servlet.DispatcherType;
import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URI;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.util.Arrays;
import java.util.Collections;
import java.util.Date;
import java.util.EnumSet;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;
import org.eclipse.jetty.server.Server;
import org.eclipse.jetty.server.ServerConnector;
import org.eclipse.jetty.servlet.FilterHolder;
import org.eclipse.jetty.servlet.ServletContextHandler;
import org.eclipse.jetty.servlet.ServletHolder;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * Modo remoto del filtro: api_key, basic y grs1 verificados por un auth-server simulado con un
 * {@code HttpServer} del JDK, invalidación por el feed y verificación de {@code cnf} (DPoP y mTLS).
 */
class GuardianRemoteFilterTest {

  private static final String ISS = "https://auth.example.com";
  private static final String AUD = "api://orders";
  private static final String KEY =
      "gdn_live_00P9MVMcaXWHEX8yi_aEXyxpkgGu24G7gLNbX9arb9y9l1PdI6lUEtHs1wuoa_3kv2Kk";
  private static final String VERIFY = "/v1/credentials/verify";
  private static final byte[] HMAC = new byte[32];

  private StubServer auth;
  private Server jetty;
  private ECKey signing;
  private ECKey holder;
  private int port;
  private RemoteCredentialClient client;
  private RemoteCredentialVerifier apiKey;
  private volatile String verifyBody;
  private volatile int verifyStatus = 200;
  private final MemoryNonceStore jti = new MemoryNonceStore();
  private final long now = System.currentTimeMillis() / 1000L;

  private static String active(String type, int ttl) {
    return "{\"active\":true,\"type\":\""
        + type
        + "\",\"client_id\":\"svc-reports\",\"sub\":\"svc-reports\",\"tenant\":\"acme\","
        + "\"scopes\":[\"reports:read\"],\"status\":\"active\",\"kid\":\"K1\",\"exp\":null,"
        + "\"cache_ttl\":"
        + ttl
        + "}";
  }

  @BeforeEach
  void setUp() throws Exception {
    signing = new ECKeyGenerator(Curve.P_256).keyID("k1").algorithm(JWSAlgorithm.ES256).generate();
    holder = new ECKeyGenerator(Curve.P_256).generate();
    verifyBody = active("api_key", 60);
    auth =
        new StubServer()
            .on(
                "/jwks",
                r -> new StubServer.Reply(200, new JWKSet(signing.toPublicJWK()).toString()))
            .on(VERIFY, r -> new StubServer.Reply(verifyStatus, bodyFor(r.body)))
            .on(
                "/v1/credentials/revocations",
                r ->
                    new StubServer.Reply(
                        200,
                        "{\"events\":[{\"seq\":1,\"clientId\":\"svc-reports\",\"kid\":null}],"
                            + "\"nextSince\":1}"))
            .start();
    client =
        new RemoteCredentialClient(
            new UrlConnectionTransport(),
            URI.create(auth.url(VERIFY)),
            () -> "Bearer rs-token",
            60,
            false,
            Clock.systemUTC());
    apiKey = RemoteCredentialVerifier.apiKey(client, "gdn");
    RemoteJwkSource jwks =
        new RemoteJwkSource(
            new UrlConnectionTransport(),
            URI.create(auth.url("/jwks")),
            Duration.ofMinutes(5),
            Duration.ofSeconds(30),
            Clock.systemUTC());
    Confirmation.Options cnf =
        new Confirmation.Options(
            new Confirmation.DpopConfig(
                jti, 60, r -> "http://127.0.0.1:" + port + r.target().replaceAll("\\?.*", "")),
            r -> r.header("x-test-cert"));
    CredentialPipeline pipeline =
        new CredentialPipeline(
            Arrays.asList(
                Extractors.apiKey("x-api-key"),
                Extractors.basic(),
                Extractors.grs1(),
                Extractors.bearer()),
            Arrays.<CredentialVerifier>asList(
                apiKey,
                RemoteCredentialVerifier.basic(client),
                RemoteCredentialVerifier.grs1(client),
                new BearerCredentialVerifier(jwks, ISS, AUD, 0, null, cnf)),
            new DefaultPrincipalResolver());
    GuardianFilter filter = GuardianFilter.builder(pipeline).build();
    ServletContextHandler ctx = new ServletContextHandler();
    ctx.addFilter(new FilterHolder(filter), "/*", EnumSet.of(DispatcherType.REQUEST));
    ctx.addServlet(
        new ServletHolder(
            new HttpServlet() {
              @Override
              protected void service(HttpServletRequest req, HttpServletResponse res)
                  throws IOException {
                String body = new String(readAll(req.getInputStream()), StandardCharsets.UTF_8);
                res.getWriter()
                    .print(
                        GuardianAttributes.principal(req).subject()
                            + "|"
                            + GuardianAttributes.principal(req).tenantId()
                            + "|body="
                            + body);
              }
            }),
        "/*");
    jetty = new Server();
    ServerConnector c = new ServerConnector(jetty);
    c.setHost("127.0.0.1");
    jetty.addConnector(c);
    jetty.setHandler(ctx);
    jetty.start();
    port = c.getLocalPort();
  }

  /** El simulador responde con el tipo que le pidieron, como el servidor real. */
  private String bodyFor(String request) {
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

  @AfterEach
  void tearDown() throws Exception {
    jetty.stop();
    auth.close();
  }

  private static byte[] readAll(InputStream in) throws IOException {
    ByteArrayOutputStream o = new ByteArrayOutputStream();
    byte[] b = new byte[1024];
    int n;
    while ((n = in.read(b)) > 0) {
      o.write(b, 0, n);
    }
    return o.toByteArray();
  }

  private static final class Res {
    int status;
    String body;
  }

  private Res call(String method, String path, byte[] body, String... headers) throws Exception {
    HttpURLConnection c =
        (HttpURLConnection) new URL("http://127.0.0.1:" + port + path).openConnection();
    c.setRequestMethod(method);
    for (int i = 0; i < headers.length; i += 2) {
      c.setRequestProperty(headers[i], headers[i + 1]);
    }
    if (body != null) {
      c.setDoOutput(true);
      c.getOutputStream().write(body);
    }
    Res r = new Res();
    r.status = c.getResponseCode();
    InputStream in = r.status >= 400 ? c.getErrorStream() : c.getInputStream();
    r.body = new String(readAll(in), StandardCharsets.UTF_8);
    return r;
  }

  @Test
  void apiKeyVerificadaEnRemotoSeCacheaYElFeedLaInvalida() throws Exception {
    Res first = call("GET", "/items", null, "x-api-key", KEY);
    assertThat(first.status).isEqualTo(200);
    assertThat(first.body).startsWith("svc-reports|acme|");
    call("GET", "/items", null, "x-api-key", KEY);
    assertThat(auth.hits(VERIFY)).isEqualTo(1);
    try (RevocationFeed feed =
        RevocationFeed.builder(
                URI.create(auth.url("/v1/credentials/revocations")), () -> "Bearer rs")
            .target(client)
            .build()) {
      assertThat(feed.pollOnce()).isEqualTo(1);
    }
    call("GET", "/items", null, "x-api-key", KEY);
    assertThat(auth.hits(VERIFY)).isEqualTo(2);
  }

  @Test
  void unaCredencialInactivaEs401YUnEmisorCaidoFallaCerradoCon503() throws Exception {
    verifyBody = "{\"active\":false}";
    assertThat(call("GET", "/items", null, "x-api-key", KEY).status).isEqualTo(401);
    verifyStatus = 500;
    assertThat(call("GET", "/items", null, "x-api-key", KEY).status).isEqualTo(503);
    assertThat(call("GET", "/items", null, "x-api-key", "no-es-una-key").status).isEqualTo(401);
  }

  @Test
  void basicSeVerificaEnRemoto() throws Exception {
    verifyBody = active("basic", 30);
    String basic =
        java.util.Base64.getEncoder()
            .encodeToString("svc-reports:gcs1_x".getBytes(StandardCharsets.UTF_8));
    Res r = call("GET", "/items", null, "Authorization", "Basic " + basic);
    assertThat(r.status).isEqualTo(200);
    assertThat(auth.last().body).contains("\"type\":\"basic\"");
  }

  @Test
  void grs1ArmaElCanonicalConElCuerpoCrudoYReponeElCuerpoParaElControlador() throws Exception {
    verifyBody = active("grs1", 0);
    byte[] body = "{\"x\":1}".getBytes(StandardCharsets.UTF_8);
    Grs1Request g =
        new Grs1Request(
            "POST",
            "/echo",
            Collections.singletonList(new String[] {"Host", "127.0.0.1:" + port}),
            body);
    Grs1.Signed s = Grs1.sign(Grs1Key.hmac(HMAC), "kid1", now, g, Arrays.asList("host"));
    Res r =
        call(
            "POST",
            "/echo",
            body,
            "Authorization",
            s.authorization(),
            "Content-Type",
            "application/json");
    assertThat(r.status).isEqualTo(200);
    assertThat(r.body).endsWith("body={\"x\":1}");
    assertThat(auth.last().body).contains(s.canonical().replace("\n", "\\n"));
    assertThat(auth.last().body).doesNotContain("\"x\":1");
  }

  private String token(Map<String, Object> cnf) throws Exception {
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
            .claim("scope", "items:read");
    if (cnf != null) {
      b.claim("cnf", cnf);
    }
    return new AccessTokenSigner(signing).sign(b.build());
  }

  private String proof(String token, String path, String jtiValue) throws Exception {
    SignedJWT jwt =
        new SignedJWT(
            new JWSHeader.Builder(JWSAlgorithm.ES256)
                .type(new JOSEObjectType("dpop+jwt"))
                .jwk(holder.toPublicJWK())
                .build(),
            new JWTClaimsSet.Builder()
                .claim("htm", "GET")
                .claim("htu", "http://127.0.0.1:" + port + path)
                .claim("iat", now)
                .jwtID(jtiValue)
                .claim("ath", Dpop.sha256B64u(token))
                .build());
    jwt.sign(new ECDSASigner(holder));
    return jwt.serialize();
  }

  private Map<String, Object> jktCnf() throws Exception {
    Map<String, Object> cnf = new LinkedHashMap<String, Object>();
    cnf.put("jkt", holder.computeThumbprint().toString());
    return cnf;
  }

  @Test
  void unTokenConCnfJktYPruebaDpopValidaSeAceptaYSuReplayNo() throws Exception {
    String t = token(jktCnf());
    String p = proof(t, "/items", UUID.randomUUID().toString());
    Res ok = call("GET", "/items?q=1", null, "Authorization", "DPoP " + t, "DPoP", p);
    assertThat(ok.status).isEqualTo(200);
    Res replay = call("GET", "/items?q=1", null, "Authorization", "DPoP " + t, "DPoP", p);
    assertThat(replay.status).isEqualTo(401);
    Res bearerOk =
        call(
            "GET",
            "/items",
            null,
            "Authorization",
            "Bearer " + t,
            "DPoP",
            proof(t, "/items", UUID.randomUUID().toString()));
    assertThat(bearerOk.status).isEqualTo(200);
  }

  @Test
  void unTokenConCnfJktSinPruebaOConPruebaDeOtroTokenSeRechaza() throws Exception {
    String t = token(jktCnf());
    assertThat(call("GET", "/items", null, "Authorization", "Bearer " + t).status).isEqualTo(401);
    String other = token(Collections.<String, Object>singletonMap("jkt", "otro"));
    String p = proof(other, "/items", UUID.randomUUID().toString());
    assertThat(call("GET", "/items", null, "Authorization", "DPoP " + t, "DPoP", p).status)
        .isEqualTo(401);
  }

  @Test
  void unTokenConCnfX5tSeComparaConElThumbprintQueEntregaLaAplicacion() throws Exception {
    String t = token(Collections.<String, Object>singletonMap("x5t#S256", "thumb-ok"));
    assertThat(
            call("GET", "/items", null, "Authorization", "Bearer " + t, "x-test-cert", "thumb-ok")
                .status)
        .isEqualTo(200);
    assertThat(
            call("GET", "/items", null, "Authorization", "Bearer " + t, "x-test-cert", "otro")
                .status)
        .isEqualTo(401);
    assertThat(call("GET", "/items", null, "Authorization", "Bearer " + t).status).isEqualTo(401);
  }

  @Test
  void sinCertificadoDelContenedorElThumbprintEsNulo() {
    HttpServletRequest noCert =
        (HttpServletRequest)
            java.lang.reflect.Proxy.newProxyInstance(
                getClass().getClassLoader(),
                new Class<?>[] {HttpServletRequest.class},
                (proxy, method, args) -> null);
    assertThat(ServletCredentials.peerCertificateThumbprint(noCert)).isNull();
  }
}
