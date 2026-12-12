package io.github.josepanz.guardian.core.credverify;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.github.josepanz.guardian.core.GuardianException;
import io.github.josepanz.guardian.core.grs.Grs1;
import io.github.josepanz.guardian.core.grs.Grs1Key;
import io.github.josepanz.guardian.core.grs.Grs1Request;
import io.github.josepanz.guardian.core.http.UrlConnectionTransport;
import io.github.josepanz.guardian.core.pipeline.Credential;
import io.github.josepanz.guardian.core.pipeline.CredentialRequest;
import io.github.josepanz.guardian.core.pipeline.CredentialType;
import io.github.josepanz.guardian.core.pipeline.VerifiedCredential;
import io.github.josepanz.guardian.core.testing.MutableClock;
import io.github.josepanz.guardian.core.testing.StubServer;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Collections;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/** Verificadores remotos contra un {@code HttpServer} del JDK que simula credentials/verify. */
class RemoteCredentialVerifierTest {

  private static final String KEY =
      "gdn_live_00P9MVMcaXWHEX8yi_aEXyxpkgGu24G7gLNbX9arb9y9l1PdI6lUEtHs1wuoa_3kv2Kk";
  private static final long T0 = 1_700_000_000L;
  private static final String PATH = "/v1/credentials/verify";

  private StubServer server;
  private MutableClock clock;
  private RemoteCredentialClient client;
  private final AtomicReference<StubServer.Reply> reply = new AtomicReference<StubServer.Reply>();

  private static StubServer.Reply active(String type, String extra) {
    return new StubServer.Reply(
        200,
        "{\"active\":true,\"type\":\""
            + type
            + "\",\"client_id\":\"svc-reports\",\"sub\":\"svc-reports\",\"tenant\":\"acme\","
            + "\"scopes\":[\"reports:read\"],\"status\":\"active\",\"kid\":\"K1\","
            + "\"profile\":\"integrator\""
            + extra
            + "}");
  }

  @BeforeEach
  void up() {
    clock = new MutableClock(T0 * 1000L);
    reply.set(active("api_key", ",\"exp\":null,\"cache_ttl\":60"));
    server = new StubServer().on(PATH, r -> reply.get()).start();
    client =
        new RemoteCredentialClient(
            new UrlConnectionTransport(),
            URI.create(server.url(PATH)),
            () -> "Bearer rs-token",
            60,
            false,
            clock);
  }

  @AfterEach
  void down() {
    server.close();
  }

  private static Credential cred(String type, String value, String ip) {
    CredentialRequest r =
        new CredentialRequest(
            "GET",
            "/items",
            Collections.singletonList(new String[] {"Host", "api.example.com"}),
            () -> new byte[0],
            ip);
    return new Credential(type, value.getBytes(StandardCharsets.UTF_8), r);
  }

  private VerifiedCredential apiKey(RemoteCredentialVerifier v, long now) {
    return v.verify(cred(CredentialType.API_KEY, KEY, null), now);
  }

  @Test
  void apiKeyVerificadaEnRemotoArmaElPrincipalYEnviaLaCredencialDelRs() {
    VerifiedCredential v =
        RemoteCredentialVerifier.apiKey(client, "gdn")
            .verify(cred(CredentialType.API_KEY, KEY, "203.0.113.9"), T0);
    assertThat(v.attributes()).containsEntry("client_id", "svc-reports");
    assertThat(v.attributes()).containsEntry("tid", "acme");
    assertThat(v.attributes()).containsEntry("kid", "K1");
    assertThat(v.attributes().get("scopes")).isEqualTo(Arrays.asList("reports:read"));
    StubServer.Seen seen = server.last();
    assertThat(seen.method).isEqualTo("POST");
    assertThat(seen.headers.get("authorization")).isEqualTo("Bearer rs-token");
    assertThat(seen.body)
        .contains("\"type\":\"api_key\"")
        .contains("\"client_ip\":\"203.0.113.9\"");
  }

  @Test
  void cacheaApiKeyHastaElTtlYNoSirveLoVencidoNiConStaleIfError() {
    RemoteCredentialVerifier v = RemoteCredentialVerifier.apiKey(client, null);
    apiKey(v, T0);
    apiKey(v, T0);
    assertThat(server.hits(PATH)).isEqualTo(1);
    clock.advanceSeconds(61);
    reply.set(new StubServer.Reply(503, "{}"));
    assertThatThrownBy(() -> apiKey(v, T0 + 61))
        .isInstanceOf(GuardianException.class)
        .hasFieldOrPropertyWithValue("code", "UPSTREAM_UNAVAILABLE");
  }

  @Test
  void elExpDeLaCredencialAcotaLaCache() {
    reply.set(active("api_key", ",\"exp\":" + (T0 + 10) + ",\"cache_ttl\":60"));
    RemoteCredentialVerifier v = RemoteCredentialVerifier.apiKey(client, null);
    apiKey(v, T0);
    clock.advanceSeconds(9);
    apiKey(v, T0 + 9);
    assertThat(server.hits(PATH)).isEqualTo(1);
    clock.advanceSeconds(1);
    apiKey(v, T0 + 10);
    assertThat(server.hits(PATH)).isEqualTo(2);
  }

  @Test
  void cacheTtlCeroDelServidorNoCachea() {
    reply.set(active("api_key", ",\"exp\":null,\"cache_ttl\":0"));
    RemoteCredentialVerifier v = RemoteCredentialVerifier.apiKey(client, null);
    apiKey(v, T0);
    apiKey(v, T0);
    assertThat(server.hits(PATH)).isEqualTo(2);
  }

  @Test
  void invalidaPorClientIdYPorKid() {
    RemoteCredentialVerifier v = RemoteCredentialVerifier.apiKey(client, null);
    apiKey(v, T0);
    v.invalidate("svc-reports");
    apiKey(v, T0);
    assertThat(server.hits(PATH)).isEqualTo(2);
    v.invalidate("K1");
    apiKey(v, T0);
    assertThat(server.hits(PATH)).isEqualTo(3);
    v.invalidate("otro");
    apiKey(v, T0);
    assertThat(server.hits(PATH)).isEqualTo(3);
  }

  @Test
  void basicSeVerificaYSeCachea() {
    reply.set(active("basic", ",\"exp\":null,\"cache_ttl\":30"));
    RemoteCredentialVerifier v = RemoteCredentialVerifier.basic(client);
    String basic =
        java.util.Base64.getEncoder()
            .encodeToString("svc-reports:gcs1_x".getBytes(StandardCharsets.UTF_8));
    VerifiedCredential r = v.verify(cred(CredentialType.BASIC, basic, null), T0);
    v.verify(cred(CredentialType.BASIC, basic, null), T0);
    assertThat(r.type()).isEqualTo("basic");
    assertThat(server.hits(PATH)).isEqualTo(1);
    assertThat(server.last().body).contains("\"type\":\"basic\"");
  }

  @Test
  void grs1ArmaElCanonicalConElCuerpoCrudoNoLoEnviaYNuncaSeCachea() {
    reply.set(active("grs1", ",\"exp\":null,\"cache_ttl\":0"));
    byte[] body = "{\"secreto\":\"no-viaja\"}".getBytes(StandardCharsets.UTF_8);
    java.util.List<String[]> headers =
        Collections.singletonList(new String[] {"Host", "api.example.com"});
    Grs1Request g = new Grs1Request("POST", "/items?b=2&a=1", headers, body);
    Grs1.Signed s = Grs1.sign(Grs1Key.hmac(new byte[32]), "kid1", T0, g, Arrays.asList("host"));
    CredentialRequest r =
        new CredentialRequest("POST", "/items?b=2&a=1", headers, () -> body, "10.0.0.1");
    Credential c =
        new Credential(CredentialType.GRS1, s.authorization().getBytes(StandardCharsets.UTF_8), r);
    RemoteCredentialVerifier v = RemoteCredentialVerifier.grs1(client);
    v.verify(c, T0);
    v.verify(c, T0);
    assertThat(server.hits(PATH)).isEqualTo(2);
    String sent = server.last().body;
    assertThat(sent).contains("\"type\":\"grs1\"").contains("\"kid\":\"kid1\"");
    assertThat(sent).contains("\"scheme\":\"GRS1-HMAC-SHA256\"");
    assertThat(sent).contains(s.canonical().replace("\n", "\\n"));
    assertThat(sent).doesNotContain("no-viaja");
  }

  @Test
  void rechazaOFallaCerradoAnteCualquierRespuestaQueNoSeaActiveTrue() {
    RemoteCredentialVerifier v = RemoteCredentialVerifier.apiKey(client, null);
    Object[][] cases = {
      {200, "{\"active\":false}", "CREDENTIAL_INACTIVE"},
      {400, "{}", "BAD_CREDENTIAL"},
      {401, "{}", "UPSTREAM_UNAVAILABLE"},
      {403, "{}", "UPSTREAM_UNAVAILABLE"},
      {429, "{}", "UPSTREAM_UNAVAILABLE"},
      {500, "{}", "UPSTREAM_UNAVAILABLE"},
      {200, "no es json", "UPSTREAM_UNAVAILABLE"},
      {200, "{\"active\":\"true\"}", "UPSTREAM_UNAVAILABLE"},
      {200, "{\"active\":true}", "UPSTREAM_UNAVAILABLE"},
    };
    for (Object[] c : cases) {
      reply.set(new StubServer.Reply((Integer) c[0], (String) c[1]));
      assertThatThrownBy(() -> apiKey(v, T0))
          .as(c[1].toString())
          .isInstanceOf(GuardianException.class)
          .hasFieldOrPropertyWithValue("code", c[2]);
    }
    // el tipo de la respuesta debe coincidir con el pedido
    reply.set(active("basic", ",\"exp\":null,\"cache_ttl\":0"));
    assertThatThrownBy(() -> apiKey(v, T0))
        .hasFieldOrPropertyWithValue("code", "UPSTREAM_UNAVAILABLE");
  }

  @Test
  void unaCredencialSinFormaSeRechazaSinLlamarALaRed() {
    RemoteCredentialVerifier v = RemoteCredentialVerifier.apiKey(client, "gdn");
    assertThatThrownBy(() -> v.verify(cred(CredentialType.API_KEY, "no-es-una-key", null), T0))
        .isInstanceOf(GuardianException.class);
    RemoteCredentialVerifier plain = RemoteCredentialVerifier.apiKey(client, null);
    assertThatThrownBy(() -> plain.verify(cred(CredentialType.API_KEY, "a\nb", null), T0))
        .hasFieldOrPropertyWithValue("code", "BAD_CREDENTIAL");
    assertThat(server.hits(PATH)).isEqualTo(0);
  }

  @Test
  void unaIpQueNoEsLiteralSeOmiteSinInvalidarElPedido() {
    RemoteCredentialVerifier.apiKey(client, null)
        .verify(cred(CredentialType.API_KEY, KEY, "no-es-ip"), T0);
    assertThat(server.last().body).doesNotContain("client_ip");
  }

  @Test
  void rechazaHttpFueraDeLoopbackYNoFiltraLaCredencialEnErrores() {
    assertThatThrownBy(
            () ->
                new RemoteCredentialClient(
                    new UrlConnectionTransport(),
                    URI.create("http://auth.example.com/v1/credentials/verify"),
                    () -> "x",
                    60,
                    false,
                    clock))
        .hasFieldOrPropertyWithValue("code", "INSECURE_URL");
    reply.set(new StubServer.Reply(500, "{}"));
    assertThatThrownBy(() -> apiKey(RemoteCredentialVerifier.apiKey(client, null), T0))
        .satisfies(e -> assertThat(e.toString()).doesNotContain(KEY));
  }

  @Test
  void acotaLasEntradasPorCliente() {
    VerificationCache<String> c = new VerificationCache<String>(100, 2, clock);
    c.put("a", "1", Arrays.asList("cli"), 60_000);
    c.put("b", "2", Arrays.asList("cli"), 60_000);
    c.put("c", "3", Arrays.asList("cli"), 60_000);
    assertThat(c.get("a")).isNull();
    assertThat(c.get("c")).isEqualTo("3");
    assertThat(c.size()).isEqualTo(2);
  }
}
