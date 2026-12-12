package io.github.josepanz.guardian.core.captcha;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.github.josepanz.guardian.core.http.UrlConnectionTransport;
import io.github.josepanz.guardian.core.testing.StubServer;
import java.net.URI;
import java.nio.charset.StandardCharsets;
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
