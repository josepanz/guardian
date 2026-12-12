package io.github.josepanz.guardian.core.jwks;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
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

class RemoteJwkSourceTest {

  private StubServer server;
  private final AtomicReference<String> jwks = new AtomicReference<String>();
  private final AtomicReference<Integer> status = new AtomicReference<Integer>(200);
  private final MutableClock clock = new MutableClock(1_000_000L);
  private RemoteJwkSource source;

  private static ECKey key(String kid) throws Exception {
    return new ECKeyGenerator(Curve.P_256).keyID(kid).algorithm(JWSAlgorithm.ES256).generate();
  }

  @BeforeEach
  void setUp() throws Exception {
    jwks.set(new JWKSet(key("k1").toPublicJWK()).toString());
    server =
        new StubServer().on("/jwks", r -> new StubServer.Reply(status.get(), jwks.get())).start();
    source =
        new RemoteJwkSource(
            new UrlConnectionTransport(),
            URI.create(server.url("/jwks")),
            Duration.ofSeconds(300),
            Duration.ofSeconds(30),
            clock);
  }

  @AfterEach
  void tearDown() {
    server.close();
  }

  @Test
  void descargaUnaVezYSirveDeCacheDentroDelTtl() {
    assertThat(source.keysFor("k1").getKeyByKeyId("k1")).isNotNull();
    source.keysFor("k1");
    source.keysFor(null);
    assertThat(server.hits("/jwks")).isEqualTo(1);
  }

  @Test
  void unKidNuevoDispararefrescoYVeLaClaveRotada() throws Exception {
    source.keysFor("k1");
    jwks.set(new JWKSet(key("k2").toPublicJWK()).toString());
    clock.advanceSeconds(31);
    assertThat(source.keysFor("k2").getKeyByKeyId("k2")).isNotNull();
    assertThat(server.hits("/jwks")).isEqualTo(2);
  }

  @Test
  void elCooldownLimitaLasDescargasAnteKidsFalsos() {
    source.keysFor("k1");
    clock.advanceSeconds(31);
    for (int i = 0; i < 50; i++) {
      source.keysFor("falso-" + i);
    }
    assertThat(server.hits("/jwks")).isEqualTo(2); // inicial + una tras el cooldown
  }

  @Test
  void sinCacheYConElEmisorCaidoFallaCerrado() {
    status.set(503);
    assertThatThrownBy(() -> source.keysFor("k1"))
        .isInstanceOf(GuardianException.class)
        .extracting("code")
        .isEqualTo("UPSTREAM_UNAVAILABLE");
    // Dentro del cooldown no se reintenta: no se golpea al emisor caído.
    assertThatThrownBy(() -> source.keysFor("k1")).isInstanceOf(GuardianException.class);
    assertThat(server.hits("/jwks")).isEqualTo(1);
  }

  @Test
  void conCacheYElEmisorCaidoSigueSirviendoLasClavesPublicasConocidas() {
    source.keysFor("k1");
    status.set(500);
    clock.advanceSeconds(400);
    assertThat(source.keysFor("k1").getKeyByKeyId("k1")).isNotNull();
  }
}
