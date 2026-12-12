package io.github.josepanz.guardian.core.status;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.github.josepanz.guardian.core.http.UrlConnectionTransport;
import io.github.josepanz.guardian.core.testing.MutableClock;
import io.github.josepanz.guardian.core.testing.StubServer;
import java.net.URI;
import java.time.Duration;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

class CredentialStatusClientTest {

  private StubServer server;
  private final AtomicReference<Integer> code = new AtomicReference<Integer>(200);
  private final AtomicReference<String> body = new AtomicReference<String>();
  private final MutableClock clock = new MutableClock(1_700_000_000_000L);
  private CredentialStatusClient client;

  @BeforeEach
  void setUp() {
    body.set(
        "{\"clientId\":\"c1\",\"kid\":\"abc\",\"status\":\"active\",\"generation\":2,"
            + "\"graceUntil\":\"2030-01-01T00:00:00.000Z\",\"expiresAt\":null}");
    server =
        new StubServer()
            .on("/v1/credentials/status", r -> new StubServer.Reply(code.get(), body.get()))
            .start();
    client =
        new CredentialStatusClient(
            new UrlConnectionTransport(),
            URI.create(server.url("/v1/credentials/status")),
            () -> "Basic v",
            Duration.ofMinutes(10), // se acota a 60 s
            clock);
  }

  @AfterEach
  void tearDown() {
    server.close();
  }

  @Test
  void interpretaElEstadoYAutenticaComoValidador() {
    CredentialStatus s = client.status("abc");
    assertThat(s.clientId()).isEqualTo("c1");
    assertThat(s.generation()).isEqualTo(2L);
    assertThat(s.graceUntil()).isEqualTo(1893456000L);
    assertThat(s.expiresAt()).isNull();
    assertThat(server.last().uri).endsWith("?kid=abc");
    assertThat(server.last().headers.get("authorization")).isEqualTo("Basic v");
  }

  @Test
  void laCachePositivaNuncaSuperaLos60Segundos() {
    client.status("abc");
    clock.advanceSeconds(59);
    client.status("abc");
    assertThat(server.hits("/v1/credentials/status")).isEqualTo(1);
    clock.advanceSeconds(2);
    client.status("abc");
    assertThat(server.hits("/v1/credentials/status")).isEqualTo(2);
  }

  @Test
  void unaKeyRevocadaSeVeAlVencerLaCacheYSinStaleIfError() {
    client.status("abc");
    body.set("{\"clientId\":\"c1\",\"status\":\"revoked\"}");
    clock.advanceSeconds(61);
    assertThat(client.status("abc").status()).isEqualTo("revoked");
    clock.advanceSeconds(61);
    code.set(500);
    assertThatThrownBy(() -> client.status("abc"))
        .extracting("code")
        .isEqualTo("UPSTREAM_UNAVAILABLE");
  }

  @Test
  void un404SeDevuelveNullYUn401DelValidadorFallaCerrado() {
    code.set(404);
    assertThat(client.status("zzz")).isNull();
    code.set(401);
    assertThatThrownBy(() -> client.status("otro"))
        .extracting("code")
        .isEqualTo("UPSTREAM_UNAVAILABLE");
  }
}
