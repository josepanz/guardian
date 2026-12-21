package io.github.josepanz.guardian.core.pipeline;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import io.github.josepanz.guardian.core.GuardianException;
import io.github.josepanz.guardian.core.gak.Gak1;
import io.github.josepanz.guardian.core.gak.GeneratedApiKey;
import io.github.josepanz.guardian.core.gkd.Keyring;
import io.github.josepanz.guardian.core.gkd.VersionState;
import io.github.josepanz.guardian.core.grs.Grs1;
import io.github.josepanz.guardian.core.grs.Grs1Key;
import io.github.josepanz.guardian.core.grs.Grs1Request;
import io.github.josepanz.guardian.core.grs.MemoryNonceStore;
import io.github.josepanz.guardian.core.grs.NonceStore;
import io.github.josepanz.guardian.core.http.UrlConnectionTransport;
import io.github.josepanz.guardian.core.introspection.IntrospectionClient;
import io.github.josepanz.guardian.core.jwks.RemoteJwkSource;
import io.github.josepanz.guardian.core.status.CredentialStatusClient;
import io.github.josepanz.guardian.core.testing.StubServer;
import io.github.josepanz.guardian.core.token.AccessTokenSigner;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.Date;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

class CredentialPipelineTest {

  private static final String ISS = "https://auth.example.com";
  private static final String AUD = "api://orders";

  private StubServer server;
  private ECKey signingKey;
  private final AtomicReference<String> introspectReply =
      new AtomicReference<String>("{\"active\":false}");
  private final AtomicReference<String> statusReply = new AtomicReference<String>();
  private final AtomicReference<Integer> statusCode = new AtomicReference<Integer>(200);
  private Keyring keyring;
  private CredentialPipeline pipeline;
  private final long now = System.currentTimeMillis() / 1000L;
  private final NonceStore nonces = new MemoryNonceStore();
  private static final byte[] HMAC_KEY = new byte[32];

  @BeforeEach
  void setUp() throws Exception {
    Arrays.fill(HMAC_KEY, (byte) 7);
    signingKey =
        new ECKeyGenerator(Curve.P_256).keyID("k1").algorithm(JWSAlgorithm.ES256).generate();
    byte[] root = new byte[32];
    Arrays.fill(root, (byte) 1);
    keyring = Keyring.builder().add(1, root, VersionState.ACTIVE).build();
    server =
        new StubServer()
            .on(
                "/jwks",
                r -> new StubServer.Reply(200, new JWKSet(signingKey.toPublicJWK()).toString()))
            .on("/introspect", r -> new StubServer.Reply(200, introspectReply.get()))
            .on("/status", r -> new StubServer.Reply(statusCode.get(), statusReply.get()))
            .start();
    UrlConnectionTransport http = new UrlConnectionTransport();
    Clock clock = Clock.systemUTC();
    RemoteJwkSource jwks =
        new RemoteJwkSource(
            http,
            URI.create(server.url("/jwks")),
            Duration.ofMinutes(5),
            Duration.ofSeconds(30),
            clock);
    IntrospectionClient introspection =
        new IntrospectionClient(
            http,
            URI.create(server.url("/introspect")),
            () -> "Basic x",
            Duration.ofSeconds(30),
            clock);
    CredentialStatusClient status =
        new CredentialStatusClient(
            http,
            URI.create(server.url("/status")),
            () -> "Basic y",
            Duration.ofSeconds(60),
            clock);
    ClientSecretRegistry secrets =
        new ClientSecretRegistry() {
          @Override
          public ClientSecretRecord find(String clientId) {
            if (!"client-1".equals(clientId)) {
              return null;
            }
            return new ClientSecretRecord(
                "client-1",
                "t1",
                1,
                io.github.josepanz.guardian.core.gak.Gak1.importedLookup(
                    keyring, 1, basicSecret().toCharArray()),
                "active",
                null,
                Collections.singleton("items:read"));
          }
        };
    Grs1KeyRegistry grs =
        new Grs1KeyRegistry() {
          @Override
          public Grs1Identity find(String kid) {
            return "kid1".equals(kid)
                ? new Grs1Identity(
                    Grs1Key.hmac(HMAC_KEY), "signer-1", "t1", Collections.singleton("items:write"))
                : null;
          }
        };
    pipeline =
        new CredentialPipeline(
            Arrays.asList(
                Extractors.bearer(),
                Extractors.basic(),
                Extractors.apiKey("x-api-key"),
                Extractors.grs1()),
            Arrays.<CredentialVerifier>asList(
                new BearerCredentialVerifier(jwks, ISS, AUD, 0, introspection),
                new ApiKeyCredentialVerifier(keyring, "gdn", "live", "t1", status),
                new BasicCredentialVerifier(keyring, secrets),
                new Grs1CredentialVerifier(grs, 300, nonces)),
            new DefaultPrincipalResolver());
  }

  @AfterEach
  void tearDown() {
    server.close();
  }

  private static String basicSecret() {
    char[] c = new char[43];
    Arrays.fill(c, 'A');
    return "gcs1_" + new String(c);
  }

  private static CredentialRequest req(String... headerPairs) {
    return reqWith("GET", "/items?b=2&a=1", new byte[0], headerPairs);
  }

  private static CredentialRequest reqWith(
      String method, String target, final byte[] body, String... pairs) {
    List<String[]> h = new ArrayList<String[]>();
    h.add(new String[] {"Host", "api.example.com"});
    for (int i = 0; i < pairs.length; i += 2) {
      h.add(new String[] {pairs[i], pairs[i + 1]});
    }
    return new CredentialRequest(method, target, h, () -> body, "127.0.0.1");
  }

  private String jwt(String aud, boolean withCnf) throws Exception {
    JWTClaimsSet.Builder b =
        new JWTClaimsSet.Builder()
            .issuer(ISS)
            .audience(aud)
            .subject("user-1")
            .jwtID("j1")
            .issueTime(new Date(now * 1000))
            .notBeforeTime(new Date(now * 1000))
            .expirationTime(new Date((now + 300) * 1000))
            .claim("tid", "t1")
            .claim("client_id", "c1")
            .claim("scope", "items:read orders:*")
            .claim("permissions", Arrays.asList("users:read"))
            .claim("acr", "urn:guardian:acr:2")
            .claim("auth_time", now);
    if (withCnf) {
      b.claim("cnf", Collections.singletonMap("jkt", "x"));
    }
    return new AccessTokenSigner(signingKey).sign(b.build());
  }

  private static void assertCode(Runnable r, String code) {
    assertThatThrownBy(r::run)
        .isInstanceOf(GuardianException.class)
        .extracting("code")
        .isEqualTo(code);
  }

  // ---- Bearer

  @Test
  void bearerJwtValidoArmaElPrincipalConScopesPermisosYAcr() throws Exception {
    Principal p = pipeline.authenticate(req("Authorization", "Bearer " + jwt(AUD, false)), now);
    assertThat(p.subject()).isEqualTo("user-1");
    assertThat(p.tenantId()).isEqualTo("t1");
    assertThat(p.hasScope("items:read")).isTrue();
    assertThat(p.hasScope("orders:cancel")).isTrue(); // comodín
    assertThat(p.hasScope("items:write")).isFalse();
    assertThat(p.hasPermission("users:read")).isTrue();
    assertThat(p.acr()).isEqualTo("urn:guardian:acr:2");
    assertThat(p.authTime()).isEqualTo(now);
  }

  @Test
  void bearerConAudienciaAjenaOLigadoPorCnfSeRechaza() throws Exception {
    String bad = jwt("api://otra", false);
    assertCode(
        () -> pipeline.authenticate(req("Authorization", "Bearer " + bad), now), "BAD_AUDIENCE");
    String bound = jwt(AUD, true);
    assertCode(
        () -> pipeline.authenticate(req("Authorization", "Bearer " + bound), now),
        "UNSUPPORTED_BINDING");
  }

  @Test
  void bearerVencidoOConFirmaAlteradaSeRechaza() throws Exception {
    String t = jwt(AUD, false);
    assertCode(
        () -> pipeline.authenticate(req("Authorization", "Bearer " + t), now + 3600), "EXPIRED");
    String[] parts = t.split("\\.");
    String tampered =
        parts[0]
            + "."
            + parts[1]
            + "."
            + (parts[2].charAt(0) == 'A' ? "B" : "A")
            + parts[2].substring(1);
    assertCode(
        () -> pipeline.authenticate(req("Authorization", "Bearer " + tampered), now),
        "INVALID_SIGNATURE");
  }

  @Test
  void bearerOpacoSeIntrospecciona() {
    introspectReply.set(
        "{\"active\":true,\"sub\":\"svc\",\"iss\":\""
            + ISS
            + "\",\"aud\":\""
            + AUD
            + "\",\"scope\":\"items:read\",\"client_id\":\"c9\"}");
    Principal p =
        pipeline.authenticate(req("Authorization", "Bearer opaque-token-0123456789abcdef"), now);
    assertThat(p.clientId()).isEqualTo("c9");
    assertThat(p.hasScope("items:read")).isTrue();
    introspectReply.set("{\"active\":false}");
    assertCode(
        () ->
            pipeline.authenticate(req("Authorization", "Bearer otro-token-0123456789abcdefg"), now),
        "TOKEN_INACTIVE");
  }

  // ---- Pipeline

  @Test
  void sinCredencialesOConMasDeUnaSeRechazaCerrado() throws Exception {
    assertCode(() -> pipeline.authenticate(req(), now), "NO_CREDENTIALS");
    String t = jwt(AUD, false);
    assertCode(
        () ->
            pipeline.authenticate(
                req("Authorization", "Bearer " + t, "x-api-key", "gdn_live_x"), now),
        "AMBIGUOUS_CREDENTIALS");
  }

  @Test
  void unTipoSinVerificadorRegistradoFallaCerrado() {
    CredentialPipeline vacio =
        new CredentialPipeline(
            Arrays.asList(Extractors.apiKey("x-api-key")),
            Collections.<CredentialVerifier>emptyList(),
            new DefaultPrincipalResolver());
    assertCode(() -> vacio.authenticate(req("x-api-key", "algo"), now), "UNSUPPORTED_CREDENTIAL");
  }

  @Test
  void agregarUnTipoNuevoEsRegistrarloSinTocarElPipeline() {
    CredentialExtractor custom =
        r ->
            r.header("x-custom") == null
                ? null
                : new Credential(
                    "custom", r.header("x-custom").getBytes(StandardCharsets.UTF_8), r);
    CredentialVerifier v =
        new CredentialVerifier() {
          @Override
          public String type() {
            return "custom";
          }

          @Override
          public VerifiedCredential verify(Credential c, long n) {
            return new VerifiedCredential(
                "custom", Collections.<String, Object>singletonMap("sub", "custom-user"));
          }
        };
    CredentialPipeline p =
        new CredentialPipeline(
            Arrays.asList(custom), Arrays.asList(v), new DefaultPrincipalResolver());
    assertThat(p.authenticate(req("x-custom", "1"), now).subject()).isEqualTo("custom-user");
  }

  // ---- GAK-1

  private GeneratedApiKey gak(Keyring k) {
    return Gak1.generate(k, "gdn", "live", 1, "t1", "client-1", 1);
  }

  @Test
  void apiKeyGak1ValidaFormatoCrcEstadoYSecreto() {
    GeneratedApiKey key = gak(keyring);
    statusReply.set(
        "{\"clientId\":\"client-1\",\"kid\":\""
            + key.kid()
            + "\",\"status\":\"active\",\"generation\":1,\"graceUntil\":null,\"expiresAt\":null}");
    Principal p = pipeline.authenticate(req("x-api-key", new String(key.key())), now);
    assertThat(p.clientId()).isEqualTo("client-1");
    assertThat(p.tenantId()).isEqualTo("t1");
  }

  @Test
  void apiKeyRevocadaOConSecretoDeOtraRaizOCrcRotoSeRechaza() {
    GeneratedApiKey key = gak(keyring);
    statusReply.set("{\"clientId\":\"client-1\",\"status\":\"revoked\",\"generation\":1}");
    assertCode(
        () -> pipeline.authenticate(req("x-api-key", new String(key.key())), now), "KEY_REVOKED");

    byte[] otra = new byte[32];
    Arrays.fill(otra, (byte) 9);
    GeneratedApiKey ajena = gak(Keyring.builder().add(1, otra, VersionState.ACTIVE).build());
    statusReply.set("{\"clientId\":\"client-1\",\"status\":\"active\",\"generation\":1}");
    assertCode(
        () -> pipeline.authenticate(req("x-api-key", new String(ajena.key())), now),
        "INVALID_SECRET");

    String k = new String(key.key());
    String roto = k.substring(0, k.length() - 1) + (k.endsWith("A") ? "B" : "A");
    assertCode(() -> pipeline.authenticate(req("x-api-key", roto), now), "BAD_CRC");
    assertThat(server.hits("/status")).isLessThanOrEqualTo(2); // el CRC roto no toca la red
  }

  @Test
  void apiKeyConElEmisorCaidoFallaCerradoCon503() {
    GeneratedApiKey key = gak(keyring);
    statusCode.set(500);
    assertThatThrownBy(() -> pipeline.authenticate(req("x-api-key", new String(key.key())), now))
        .isInstanceOfSatisfying(
            GuardianException.class, e -> assertThat(CredentialPipeline.isUnavailable(e)).isTrue());
  }

  // ---- Basic gcs1_

  private static String basic(String id, String secret) {
    return "Basic "
        + Base64.getEncoder().encodeToString((id + ":" + secret).getBytes(StandardCharsets.UTF_8));
  }

  @Test
  void basicGcs1ValidaContraElLookupConClave() {
    Principal p =
        pipeline.authenticate(req("Authorization", basic("client-1", basicSecret())), now);
    assertThat(p.clientId()).isEqualTo("client-1");
    assertThat(p.hasScope("items:read")).isTrue();
  }

  @Test
  void basicRechazaIgualUnSecretoFalsoYUnClienteInexistente() {
    char[] otro = new char[43];
    Arrays.fill(otro, 'B');
    assertCode(
        () ->
            pipeline.authenticate(
                req("Authorization", basic("client-1", "gcs1_" + new String(otro))), now),
        "INVALID_CREDENTIALS");
    assertCode(
        () -> pipeline.authenticate(req("Authorization", basic("nadie", basicSecret())), now),
        "INVALID_CREDENTIALS");
    assertCode(
        () -> pipeline.authenticate(req("Authorization", basic("client-1", "no-es-gcs1")), now),
        "INVALID_CREDENTIALS");
  }

  // ---- GRS-1

  private CredentialRequest signed(String method, byte[] body, byte[] signedBody) {
    Grs1Request g =
        new Grs1Request(
            method,
            "/items?b=2&a=1",
            Collections.singletonList(new String[] {"Host", "api.example.com"}),
            signedBody);
    Grs1.Signed s = Grs1.sign(Grs1Key.hmac(HMAC_KEY), "kid1", now, g, Arrays.asList("host"));
    return reqWith(method, "/items?b=2&a=1", body, "Authorization", s.authorization());
  }

  @Test
  void grs1AceptaLaFirmaYRechazaElReplayDelNonce() {
    byte[] body = "{\"a\":1}".getBytes(StandardCharsets.UTF_8);
    CredentialRequest r = signed("POST", body, body);
    Principal p = pipeline.authenticate(r, now);
    assertThat(p.clientId()).isEqualTo("signer-1");
    assertThat(p.hasScope("items:write")).isTrue();
    assertCode(() -> pipeline.authenticate(r, now), "REPLAYED_NONCE");
  }

  @Test
  void grs1ConCuerpoAlteradoOKidDesconocidoSeRechazaSinQuemarNonce() {
    byte[] body = "{\"a\":1}".getBytes(StandardCharsets.UTF_8);
    CredentialRequest r = signed("POST", "{\"a\":2}".getBytes(StandardCharsets.UTF_8), body);
    assertCode(() -> pipeline.authenticate(r, now), "INVALID_SIGNATURE");
    String h = r.header("authorization").replace("kid=kid1", "kid=otro");
    assertCode(
        () ->
            pipeline.authenticate(reqWith("POST", "/items?b=2&a=1", body, "Authorization", h), now),
        "UNKNOWN_KID");
  }

  @Test
  void grs1SinStoreDeNoncesDisponibleResponde503() {
    NonceStore caido =
        (k, t) -> {
          throw new IllegalStateException("redis caído");
        };
    Grs1CredentialVerifier v =
        new Grs1CredentialVerifier(
            kid ->
                new Grs1Identity(Grs1Key.hmac(HMAC_KEY), "s", "t1", Collections.<String>emptySet()),
            300,
            caido);
    CredentialPipeline p =
        new CredentialPipeline(
            Arrays.asList(Extractors.grs1()),
            Arrays.<CredentialVerifier>asList(v),
            new DefaultPrincipalResolver());
    byte[] body = new byte[0];
    assertThatThrownBy(() -> p.authenticate(signed("GET", body, body), now))
        .isInstanceOfSatisfying(
            GuardianException.class, e -> assertThat(CredentialPipeline.isUnavailable(e)).isTrue());
  }

  // ---- Permissions

  @Test
  void elComodinSoloCubreSuPropioRecurso() {
    assertThat(Permissions.matches("items:*", "items:read")).isTrue();
    assertThat(Permissions.matches("items:*", "orders:read")).isFalse();
    assertThat(Permissions.matches("*", "items:read")).isFalse();
    assertThat(Permissions.matches("items:read", "items:*")).isFalse();
    assertThat(Permissions.matches("Items:Read", "Items:Read")).isFalse(); // formato inválido
  }

  @Test
  void permisosDeRecursoUsanLaGramaticaAmpliadaYElComodinPorPrefijo() {
    assertThat(Permissions.resourceMatches("orders:items:read", "orders:items:read")).isTrue();
    assertThat(Permissions.resourceMatches("orders:*", "orders:items:read")).isTrue();
    assertThat(Permissions.resourceMatches("orders:items:*", "orders:read")).isFalse();
    assertThat(Permissions.resourceMatches("orders:*", "ordersx:read")).isFalse();
    assertThat(Permissions.resourceMatches("orders:read", "orders:*")).isFalse();
    assertThat(Permissions.resourceMatches("orders:*:read", "orders:a:read")).isFalse();
    assertThat(Permissions.resourceMatches("Orders:read", "Orders:read")).isFalse();
    assertThat(Permissions.resourceMatches("a:b:c:d:e", "a:b:c:d:e")).isFalse();
    Principal p =
        new Principal(
            "bearer",
            "u",
            null,
            null,
            java.util.Collections.<String>emptySet(),
            new java.util.LinkedHashSet<String>(java.util.Arrays.asList("orders:*", "a_b:x")),
            null,
            null);
    assertThat(p.hasResourcePermission("orders:items:read")).isTrue();
    assertThat(p.hasResourcePermission("billing:read")).isFalse();
  }

  @Test
  void elPrincipalNoExponeSecretosEnToString() {
    Credential c =
        new Credential(
            CredentialType.API_KEY, "gdn_live_secreto".getBytes(StandardCharsets.UTF_8), req());
    assertThat(c.toString()).doesNotContain("secreto");
  }
}
