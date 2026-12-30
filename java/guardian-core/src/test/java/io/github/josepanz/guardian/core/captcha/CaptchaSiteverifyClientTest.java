package io.github.josepanz.guardian.core.captcha;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.github.josepanz.guardian.core.http.UrlConnectionTransport;
import io.github.josepanz.guardian.core.testing.StubServer;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

class CaptchaSiteverifyClientTest {

  private StubServer server;
  private final AtomicReference<Integer> code = new AtomicReference<Integer>(200);
  private final AtomicReference<String> body =
      new AtomicReference<String>("{\"success\":true,\"action\":\"login\"}");
  private CaptchaSiteverifyClient client;

  @BeforeEach
  void setUp() {
    server =
        new StubServer()
            .on("/siteverify", r -> new StubServer.Reply(code.get(), body.get()))
            .start();
    client =
        new CaptchaSiteverifyClient(
            new UrlConnectionTransport(),
            URI.create(server.url("/siteverify")),
            "secreta-falsa".getBytes(StandardCharsets.UTF_8));
  }

  @AfterEach
  void tearDown() {
    server.close();
  }

  @Test
  void aceptaSoloConSuccessYLaAccionEsperada() {
    assertThat(client.verify("tok", "203.0.113.7", "login")).isTrue();
    assertThat(server.last().body)
        .contains("secret=secreta-falsa")
        .contains("response=tok")
        .contains("remoteip=203.0.113.7");
    assertThat(client.verify("tok", null, "register")).isFalse();
    body.set("{\"success\":false,\"error-codes\":[\"timeout-or-duplicate\"]}");
    assertThat(client.verify("tok", null, null)).isFalse();
  }

  @Test
  void enviaUnaIdempotencyKeyNuevaPorVerificacionOLaIndicada() {
    client.verify("tok", null, null);
    String first = server.last().body;
    assertThat(first).containsPattern("idempotency_key=[0-9a-f-]{36}");
    client.verify("tok", null, null);
    assertThat(server.last().body).isNotEqualTo(first);
    client.verify("tok", null, null, "pedido-1");
    assertThat(server.last().body).contains("idempotency_key=pedido-1");
  }

  @Test
  void laPoliticaExigeAccionYHostnameYDevuelveCdataYProveedor() {
    body.set(
        "{\"success\":true,\"action\":\"login\",\"hostname\":\"App.example.com\","
            + "\"cdata\":\"x1\",\"metadata\":{\"provider\":\"local\"}}");
    CaptchaPolicy policy =
        CaptchaPolicy.defaults()
            .withExpectedAction("login")
            .withHostnames(Collections.singletonList("*.example.com"));
    CaptchaVerification ok = client.check("tok", null, policy);
    assertThat(ok.success()).isTrue();
    assertThat(ok.failOpen()).isFalse();
    assertThat(ok.action()).isEqualTo("login");
    assertThat(ok.hostname()).isEqualTo("App.example.com");
    assertThat(ok.customData()).isEqualTo("x1");
    assertThat(ok.provider()).isEqualTo("local");
    assertThat(client.check("tok", null, policy.withExpectedAction("reset")).success()).isFalse();
    assertThat(
            client
                .check("tok", null, policy.withHostnames(Collections.singletonList("example.com")))
                .success())
        .isFalse();
    assertThat(
            client
                .check("tok", null, policy.withHostnames(Collections.<String>emptyList()))
                .success())
        .isFalse();
    body.set("{\"success\":true,\"hostname\":\"example.com\"}");
    assertThat(client.check("tok", null, policy.withExpectedAction(null)).success()).isFalse();
  }

  @Test
  void failModeOpenSoloDejaPasarSiNoHayRespuesta() {
    CaptchaPolicy open = CaptchaPolicy.defaults().withFailMode(CaptchaFailMode.OPEN);
    body.set("{\"success\":false}");
    assertThat(client.check("tok", null, open).success()).isFalse();
    assertThat(client.check("", null, open).success()).isFalse();
    body.set("no es json");
    assertThatThrownBy(() -> client.check("tok", null, open))
        .extracting("code")
        .isEqualTo("UPSTREAM_UNAVAILABLE");
    code.set(502);
    assertThat(client.check("tok", null, open).failOpen()).isTrue();
    server.close();
    assertThat(client.check("tok", null, open).failOpen()).isTrue();
  }

  @Test
  void unTokenVacioNoLlegaAlServidorYUnaRespuestaRaraFallaCerrado() {
    assertThat(client.verify("", null, null)).isFalse();
    assertThat(server.hits("/siteverify")).isEqualTo(0);
    code.set(500);
    assertThatThrownBy(() -> client.verify("tok", null, null))
        .extracting("code")
        .isEqualTo("UPSTREAM_UNAVAILABLE");
    code.set(200);
    body.set("no es json");
    assertThatThrownBy(() -> client.verify("tok", null, null))
        .extracting("code")
        .isEqualTo("UPSTREAM_UNAVAILABLE");
  }
}
