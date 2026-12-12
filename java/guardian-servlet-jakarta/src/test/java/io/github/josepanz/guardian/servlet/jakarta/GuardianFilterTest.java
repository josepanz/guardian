package io.github.josepanz.guardian.servlet.jakarta;

import static org.assertj.core.api.Assertions.assertThat;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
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
import io.github.josepanz.guardian.core.pipeline.Grs1CredentialVerifier;
import io.github.josepanz.guardian.core.pipeline.Grs1Identity;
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
import org.eclipse.jetty.server.Server;
import org.eclipse.jetty.server.ServerConnector;
import org.eclipse.jetty.servlet.FilterHolder;
import org.eclipse.jetty.servlet.ServletContextHandler;
import org.eclipse.jetty.servlet.ServletHolder;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

class GuardianFilterTest {

  private static final String ISS = "https://auth.example.com";
  private static final String AUD = "api://orders";
  private static final byte[] HMAC = new byte[32];

  private StubServer stub;
  private Server jetty;
  private ECKey key;
  private int port;
  private volatile int jwksStatus = 200;
  private final long now = System.currentTimeMillis() / 1000L;

  @BeforeEach
  void setUp() throws Exception {
    Arrays.fill(HMAC, (byte) 5);
    key = new ECKeyGenerator(Curve.P_256).keyID("k1").algorithm(JWSAlgorithm.ES256).generate();
    stub =
        new StubServer()
            .on(
                "/jwks",
                r -> new StubServer.Reply(jwksStatus, new JWKSet(key.toPublicJWK()).toString()))
            .start();
    RemoteJwkSource jwks =
        new RemoteJwkSource(
            new UrlConnectionTransport(),
            URI.create(stub.url("/jwks")),
            Duration.ofMinutes(5),
            Duration.ofSeconds(30),
            Clock.systemUTC());
    CredentialPipeline pipeline =
        new CredentialPipeline(
            Arrays.asList(Extractors.bearer(), Extractors.grs1()),
            Arrays.<CredentialVerifier>asList(
                new BearerCredentialVerifier(jwks, ISS, AUD, 0, null),
                new Grs1CredentialVerifier(
                    kid ->
                        "kid1".equals(kid)
                            ? new Grs1Identity(
                                Grs1Key.hmac(HMAC),
                                "signer",
                                "t1",
                                Collections.singleton("items:write"))
                            : null,
                    300,
                    new MemoryNonceStore())),
            new DefaultPrincipalResolver());
    GuardianFilter filter =
        GuardianFilter.builder(pipeline)
            .publicPath("/health")
            .require(
                "/items/**",
                Arrays.asList("items:read"),
                Collections.<String>emptyList(),
                null,
                null)
            .require(
                "/admin/**",
                Collections.<String>emptyList(),
                Arrays.asList("users:read"),
                "urn:guardian:acr:2",
                null)
            .require(
                "/echo", Arrays.asList("items:write"), Collections.<String>emptyList(), null, null)
            .build();
    ServletContextHandler ctx = new ServletContextHandler();
    ctx.addFilter(new FilterHolder(filter), "/*", EnumSet.of(DispatcherType.REQUEST));
    ctx.addServlet(
        new ServletHolder(
            new HttpServlet() {
              @Override
              protected void service(HttpServletRequest req, HttpServletResponse res)
                  throws IOException {
                io.github.josepanz.guardian.core.pipeline.Principal p =
                    GuardianAttributes.principal(req);
                String body = new String(readAll(req.getInputStream()), StandardCharsets.UTF_8);
                res.getWriter()
                    .print(
                        (p == null
                                ? "anon"
                                : p.subject()
                                    + "|"
                                    + req.getUserPrincipal().getName()
                                    + "|"
                                    + req.getAttribute(GuardianAttributes.SCOPES)
                                    + "|"
                                    + req.isUserInRole("items:read"))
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

  @AfterEach
  void tearDown() throws Exception {
    jetty.stop();
    stub.close();
  }

  private String jwt(String scope, String acr) throws Exception {
    return new AccessTokenSigner(key)
        .sign(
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
                .claim("scope", scope)
                .claim("permissions", Arrays.asList("users:read"))
                .claim("acr", acr)
                .build());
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
    String challenge;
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
    r.challenge = c.getHeaderField("WWW-Authenticate");
    return r;
  }

  @Test
  void sinCredencialesResponde401GenericoConDesafioBearer() throws Exception {
    Res r = call("GET", "/items/1", null);
    assertThat(r.status).isEqualTo(401);
    assertThat(r.challenge).isEqualTo("Bearer");
    assertThat(r.body).isEqualTo("{\"error\":\"unauthorized\"}");
  }

  @Test
  void unaRutaPublicaPasaSinCredencial() throws Exception {
    Res r = call("GET", "/health", null);
    assertThat(r.status).isEqualTo(200);
    assertThat(r.body).startsWith("anon");
  }

  @Test
  void conJwtValidoExponePrincipalAtributosYRoles() throws Exception {
    Res r =
        call(
            "GET",
            "/items/1",
            null,
            "Authorization",
            "Bearer " + jwt("items:read", "urn:guardian:acr:1"));
    assertThat(r.status).isEqualTo(200);
    assertThat(r.body).startsWith("user-1|user-1|[items:read]|true");
  }

  @Test
  void sinElScopeRequeridoResponde403() throws Exception {
    Res r =
        call(
            "GET",
            "/items/1",
            null,
            "Authorization",
            "Bearer " + jwt("orders:read", "urn:guardian:acr:1"));
    assertThat(r.status).isEqualTo(403);
  }

  @Test
  void elStepUpResponde401ConElDesafioRfc9470() throws Exception {
    Res low =
        call(
            "GET", "/admin/x", null, "Authorization", "Bearer " + jwt("a:b", "urn:guardian:acr:1"));
    assertThat(low.status).isEqualTo(401);
    assertThat(low.challenge)
        .contains("error=\"insufficient_user_authentication\"")
        .contains("acr_values=\"urn:guardian:acr:2\"");
    Res ok =
        call(
            "GET", "/admin/x", null, "Authorization", "Bearer " + jwt("a:b", "urn:guardian:acr:2"));
    assertThat(ok.status).isEqualTo(200);
  }

  @Test
  void conElEmisorCaidoFallaCerradoCon503() throws Exception {
    jwksStatus = 500;
    Res r =
        call(
            "GET",
            "/items/1",
            null,
            "Authorization",
            "Bearer " + jwt("items:read", "urn:guardian:acr:1"));
    assertThat(r.status).isEqualTo(503);
  }

  @Test
  void unTokenAlteradoNoFiltraElTokenEnLaRespuesta() throws Exception {
    String t = jwt("items:read", "urn:guardian:acr:1");
    Res r =
        call(
            "GET",
            "/items/1",
            null,
            "Authorization",
            "Bearer " + t.substring(0, t.length() - 3) + "AAA");
    assertThat(r.status).isEqualTo(401);
    assertThat(r.body).doesNotContain(t.substring(0, 20));
  }

  @Test
  void grs1RepoeElCuerpoParaElControladorYRechazaElReplay() throws Exception {
    byte[] body = "{\"x\":1}".getBytes(StandardCharsets.UTF_8);
    String host = "127.0.0.1:" + port;
    Grs1Request g =
        new Grs1Request(
            "POST", "/echo", Collections.singletonList(new String[] {"Host", host}), body);
    String auth =
        Grs1.sign(Grs1Key.hmac(HMAC), "kid1", now, g, Arrays.asList("host")).authorization();
    Res ok = call("POST", "/echo", body, "Authorization", auth, "Content-Type", "application/json");
    assertThat(ok.status).isEqualTo(200);
    assertThat(ok.body).endsWith("body={\"x\":1}");
    Res replay =
        call("POST", "/echo", body, "Authorization", auth, "Content-Type", "application/json");
    assertThat(replay.status).isEqualTo(401);
  }

  @Test
  void grs1ConCuerpoAlteradoSeRechaza() throws Exception {
    byte[] signed = "{\"x\":1}".getBytes(StandardCharsets.UTF_8);
    Grs1Request g =
        new Grs1Request(
            "POST",
            "/echo",
            Collections.singletonList(new String[] {"Host", "127.0.0.1:" + port}),
            signed);
    String auth =
        Grs1.sign(Grs1Key.hmac(HMAC), "kid1", now, g, Arrays.asList("host")).authorization();
    Res r =
        call("POST", "/echo", "{\"x\":2}".getBytes(StandardCharsets.UTF_8), "Authorization", auth);
    assertThat(r.status).isEqualTo(401);
  }
}
