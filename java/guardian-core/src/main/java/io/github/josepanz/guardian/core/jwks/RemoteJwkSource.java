package io.github.josepanz.guardian.core.jwks;

import com.nimbusds.jose.jwk.JWKSet;
import io.github.josepanz.guardian.core.GuardianException;
import io.github.josepanz.guardian.core.http.HttpReply;
import io.github.josepanz.guardian.core.http.HttpTransport;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.util.Collections;

/**
 * JWKS remota con caché (patrón proxy de caché). Se refresca al vencer el TTL y ante un {@code kid}
 * desconocido (rotación), pero nunca más de una descarga por {@code cooldown}: un atacante que
 * mande {@code kid} falsos no puede convertir al validador en un cliente de DDoS del emisor.
 * Descargar es single-flight (monitor). Si el refresco falla se siguen sirviendo las claves
 * públicas ya conocidas (no hay secreto en juego); sin ninguna caché, falla cerrado con {@code
 * UPSTREAM_UNAVAILABLE}.
 */
public final class RemoteJwkSource {

  private final HttpTransport transport;
  private final URI uri;
  private final long ttlMillis;
  private final long cooldownMillis;
  private final Clock clock;

  private JWKSet cached;
  private long fetchedAt;
  private long lastAttempt = Long.MIN_VALUE;
  private int fetches;

  /**
   * Crea la fuente.
   *
   * @param transport transporte HTTP
   * @param uri URL del documento JWKS
   * @param ttl vida de la caché
   * @param cooldown separación mínima entre descargas
   * @param clock reloj (inyectable en tests)
   */
  public RemoteJwkSource(
      HttpTransport transport, URI uri, Duration ttl, Duration cooldown, Clock clock) {
    this.transport = transport;
    this.uri = uri;
    this.ttlMillis = ttl.toMillis();
    this.cooldownMillis = cooldown.toMillis();
    this.clock = clock;
  }

  /**
   * Claves vigentes, refrescando si corresponde.
   *
   * @param kid {@code kid} del token que se va a verificar, o {@code null}
   * @return el conjunto de claves públicas
   * @throws GuardianException {@code UPSTREAM_UNAVAILABLE} si no hay claves utilizables
   */
  public synchronized JWKSet keysFor(String kid) {
    long now = clock.millis();
    boolean stale = cached == null || now - fetchedAt >= ttlMillis;
    boolean unknownKid = kid != null && cached != null && cached.getKeyByKeyId(kid) == null;
    boolean cooled = lastAttempt == Long.MIN_VALUE || now - lastAttempt >= cooldownMillis;
    if ((stale || unknownKid) && cooled) {
      refresh(now);
    }
    if (cached == null) {
      throw new GuardianException("UPSTREAM_UNAVAILABLE", "JWKS no disponible");
    }
    return cached;
  }

  /**
   * Cantidad de descargas intentadas (diagnóstico y tests).
   *
   * @return contador
   */
  public synchronized int fetchCount() {
    return fetches;
  }

  private void refresh(long now) {
    lastAttempt = now;
    fetches++;
    try {
      HttpReply r =
          transport.execute(
              "GET", uri, Collections.singletonMap("Accept", "application/json"), null);
      if (r.status() != 200) {
        return;
      }
      cached = JWKSet.parse(new String(r.body(), StandardCharsets.UTF_8));
      fetchedAt = now;
    } catch (GuardianException | java.text.ParseException e) {
      // Se conservan las claves anteriores (si las hay); el cooldown evita reintentar en ráfaga.
    }
  }
}
