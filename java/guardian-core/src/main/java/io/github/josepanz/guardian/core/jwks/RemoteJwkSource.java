package io.github.josepanz.guardian.core.jwks;

import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import io.github.josepanz.guardian.core.GuardianException;
import io.github.josepanz.guardian.core.http.HttpReply;
import io.github.josepanz.guardian.core.http.HttpTransport;
import io.github.josepanz.guardian.core.json.Json;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;

/**
 * JWKS remota con caché (patrón proxy de caché). Se refresca al vencer el TTL y ante un {@code kid}
 * desconocido (rotación), pero nunca más de una descarga por {@code cooldown}: un atacante que
 * mande {@code kid} falsos no puede convertir al validador en un cliente de DDoS del emisor.
 * Descargar es single-flight (monitor). Si el refresco falla se siguen sirviendo las claves
 * públicas ya conocidas (no hay secreto en juego); sin ninguna caché, falla cerrado con {@code
 * UPSTREAM_UNAVAILABLE}.
 *
 * <p>La JWKS puede traer claves {@code AKP} (ML-DSA-65) de los perfiles {@code hybrid} y {@code pq}
 * (spec/PQ-PROFILES §7), que nimbus no conoce: cada clave se parsea por separado y las ilegibles
 * para nimbus no tiran abajo el documento. {@link #keysFor} entrega las clásicas como {@link
 * JWKSet}; {@link #rawKeysFor} entrega todas como JSON para los perfiles PQ.
 */
public final class RemoteJwkSource {

  private final HttpTransport transport;
  private final URI uri;
  private final long ttlMillis;
  private final long cooldownMillis;
  private final Clock clock;

  private JWKSet cached;
  private List<Map<String, Object>> raw = Collections.emptyList();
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
   * Todas las claves vigentes (EC y AKP) como JSON, refrescando si corresponde. Se refresca ante un
   * {@code kid} desconocido de cualquiera de los pedidos (el del header y el {@code pqk}).
   *
   * @param kids identificadores del token (puede haber {@code null})
   * @return las claves públicas de la JWKS
   * @throws GuardianException {@code UPSTREAM_UNAVAILABLE} si no hay claves utilizables
   */
  public synchronized List<Map<String, Object>> rawKeysFor(String... kids) {
    long now = clock.millis();
    boolean stale = cached == null || now - fetchedAt >= ttlMillis;
    boolean unknownKid = false;
    if (cached != null) {
      for (String kid : kids) {
        if (kid != null && !hasRaw(kid)) {
          unknownKid = true;
        }
      }
    }
    boolean cooled = lastAttempt == Long.MIN_VALUE || now - lastAttempt >= cooldownMillis;
    if ((stale || unknownKid) && cooled) {
      refresh(now);
    }
    if (cached == null) {
      throw new GuardianException("UPSTREAM_UNAVAILABLE", "JWKS no disponible");
    }
    return raw;
  }

  private boolean hasRaw(String kid) {
    for (Map<String, Object> k : raw) {
      if (kid.equals(k.get("kid"))) {
        return true;
      }
    }
    return false;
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
      parseKeys(new String(r.body(), StandardCharsets.UTF_8));
      fetchedAt = now;
    } catch (GuardianException e) {
      // Se conservan las claves anteriores (si las hay); el cooldown evita reintentar en ráfaga.
    }
  }

  /** Parsea el documento clave por clave: una {@code AKP} no debe invalidar las demás. */
  @SuppressWarnings("unchecked")
  private void parseKeys(String body) {
    Object keys = Json.parseObject(body).get("keys");
    if (!(keys instanceof List)) {
      throw new GuardianException("BAD_JWKS");
    }
    List<JWK> classic = new ArrayList<JWK>();
    List<Map<String, Object>> all = new ArrayList<Map<String, Object>>();
    for (Object k : (List<Object>) keys) {
      if (!(k instanceof Map)) {
        continue;
      }
      Map<String, Object> jwk = (Map<String, Object>) k;
      all.add(jwk);
      try {
        classic.add(JWK.parse(jwk));
      } catch (java.text.ParseException e) {
        // clave que nimbus no conoce (AKP) o ilegible: solo se usa en los perfiles PQ
      }
    }
    cached = new JWKSet(classic);
    raw = Collections.unmodifiableList(all);
  }
}
