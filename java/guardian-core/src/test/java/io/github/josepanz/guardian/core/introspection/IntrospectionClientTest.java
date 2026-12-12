package io.github.josepanz.guardian.core.introspection;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.github.josepanz.guardian.core.GuardianException;
import io.github.josepanz.guardian.core.http.UrlConnectionTransport;
import io.github.josepanz.guardian.core.testing.MutableClock;
import io.github.josepanz.guardian.core.testing.StubServer;
import java.net.URI;
import java.time.Duration;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

class IntrospectionClientTest {

  private StubServer server;
  private final AtomicReference<String> reply = new AtomicReference<String>();
  private final MutableClock clock = new MutableClock(1_700_000_000_000L);
  private IntrospectionClient client;

  @BeforeEach
  void setUp() {
    server =
        new StubServer().on("/introspect", r -> new StubServer.Reply(200, reply.get())).start();
    client =
        new IntrospectionClient(
            new UrlConnectionTransport(),
            URI.create(server.url("/introspect")),
            () -> "Basic abc",
            Duration.ofSeconds(30),
            clock);
  }

  @AfterEach
  void tearDown() {
    server.close();
  }

  @Test
  void devuelveLosClaimsActivosYLosCacheaSinReenviarElTokenAlLog() {
    reply.set("{\"active\":true,\"sub\":\"u1\",\"scope\":\"items:read\"}");
    assertThat(client.introspect("tok-secreto-1").get("sub")).isEqualTo("u1");
    client.introspect("tok-secreto-1");
    assertThat(server.hits("/introspect")).isEqualTo(1);
    assertThat(server.last().headers.get("authorization")).isEqualTo("Basic abc");
    assertThat(server.last().body)
        .contains("token=tok-secreto-1")
        .contains("token_type_hint=access_token");
  }

  @Test
  void laCacheVenceYUnTokenRevocadoDejaDeValer() {
    reply.set("{\"active\":true,\"sub\":\"u1\"}");
    client.introspect("tok-1");
    reply.set("{\"active\":false}");
    client.introspect("tok-1"); // aún en caché
    clock.advanceSeconds(31);
    assertThatThrownBy(() -> client.introspect("tok-1"))
        .extracting("code")
        .isEqualTo("TOKEN_INACTIVE");
    assertThat(server.hits("/introspect")).isEqualTo(2);
  }

  @Test
  void laCacheNoSuperaElExpDelToken() {
    long exp = clock.millis() / 1000 + 5;
    reply.set("{\"active\":true,\"sub\":\"u1\",\"exp\":" + exp + "}");
    client.introspect("tok-2");
    clock.advanceSeconds(6);
    reply.set("{\"active\":false}");
    assertThatThrownBy(() -> client.introspect("tok-2")).isInstanceOf(GuardianException.class);
  }

  @Test
  void unTokenInactivoNoSeCachea() {
    reply.set("{\"active\":false}");
    assertThatThrownBy(() -> client.introspect("tok-3")).isInstanceOf(GuardianException.class);
    assertThatThrownBy(() -> client.introspect("tok-3")).isInstanceOf(GuardianException.class);
    assertThat(server.hits("/introspect")).isEqualTo(2);
  }

  @Test
  void unServidorCaidoFallaCerrado() {
    server.close();
    assertThatThrownBy(() -> client.introspect("tok-4"))
        .extracting("code")
        .isEqualTo("UPSTREAM_UNAVAILABLE");
  }
}
