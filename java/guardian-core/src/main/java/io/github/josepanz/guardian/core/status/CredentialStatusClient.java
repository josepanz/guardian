package io.github.josepanz.guardian.core.status;

import io.github.josepanz.guardian.core.GuardianException;
import io.github.josepanz.guardian.core.http.HttpReply;
import io.github.josepanz.guardian.core.http.HttpTransport;
import io.github.josepanz.guardian.core.http.TtlCache;
import io.github.josepanz.guardian.core.json.Json;
import java.net.URI;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Supplier;

/**
 * Cliente de {@code /v1/credentials/status} para validar API keys GAK-1 sin base de datos propia.
 * La caché positiva no supera los 60 s (GAK-1 §5) y NO hay stale-if-error: si el servidor no
 * responde, la validación falla cerrado, para no servir una key revocada. Un 404 (inexistente o de
 * otro tenant) se cachea apenas unos segundos para que un barrido de kids no sature al emisor.
 */
public final class CredentialStatusClient {

  /** Tope normativo de la caché positiva. */
  public static final Duration MAX_CACHE = Duration.ofSeconds(60);

  private static final long NEGATIVE_MILLIS = 10_000L;

  private final HttpTransport transport;
  private final URI statusUrl;
  private final Supplier<String> authorization;
  private final long ttlMillis;
  private final TtlCache<CredentialStatus> cache;

  /**
   * Crea el cliente.
   *
   * @param transport transporte HTTP
   * @param statusUrl URL de {@code /v1/credentials/status}
   * @param authorization header {@code Authorization} del validador (scope {@code
   *     credentials:read})
   * @param cacheTtl TTL de la caché positiva; se acota a 60 s
   * @param clock reloj
   */
  public CredentialStatusClient(
      HttpTransport transport,
      URI statusUrl,
      Supplier<String> authorization,
      Duration cacheTtl,
      Clock clock) {
    this.transport = transport;
    this.statusUrl = statusUrl;
    this.authorization = authorization;
    this.ttlMillis = Math.min(cacheTtl.toMillis(), MAX_CACHE.toMillis());
    this.cache = new TtlCache<CredentialStatus>(4096, clock);
  }

  /**
   * Consulta el estado de una credencial.
   *
   * @param kid kid de la API key
   * @return el estado o {@code null} si no existe
   * @throws GuardianException {@code UPSTREAM_UNAVAILABLE} ante cualquier respuesta inesperada
   */
  public CredentialStatus status(String kid) {
    TtlCache.Hit<CredentialStatus> hit = cache.get(kid);
    if (hit != null) {
      return hit.value();
    }
    Map<String, String> headers = new LinkedHashMap<String, String>();
    headers.put("Authorization", authorization.get());
    headers.put("Accept", "application/json");
    String url = statusUrl + (statusUrl.getQuery() == null ? "?" : "&") + "kid=" + enc(kid);
    HttpReply r = transport.execute("GET", URI.create(url), headers, null);
    if (r.status() == 404) {
      cache.put(kid, null, Math.min(ttlMillis, NEGATIVE_MILLIS));
      return null;
    }
    if (r.status() != 200) {
      throw new GuardianException("UPSTREAM_UNAVAILABLE", "status: HTTP " + r.status());
    }
    CredentialStatus parsed = parse(new String(r.body(), StandardCharsets.UTF_8));
    cache.put(kid, parsed, ttlMillis);
    return parsed;
  }

  private static CredentialStatus parse(String json) {
    Map<String, Object> m = Json.parseObject(json);
    Object status = m.get("status");
    Object clientId = m.get("clientId");
    if (!(status instanceof String) || !(clientId instanceof String)) {
      throw new GuardianException("UPSTREAM_UNAVAILABLE", "status: respuesta inválida");
    }
    Set<String> scopes = new LinkedHashSet<String>();
    Object raw = m.get("scopes");
    if (raw instanceof List) {
      for (Object s : (List<?>) raw) {
        if (s instanceof String) {
          scopes.add((String) s);
        }
      }
    }
    Object gen = m.get("generation");
    return new CredentialStatus(
        (String) clientId,
        m.get("kid") instanceof String ? (String) m.get("kid") : null,
        (String) status,
        gen instanceof Long ? (Long) gen : null,
        seconds(m.get("graceUntil")),
        seconds(m.get("expiresAt")),
        scopes.isEmpty() ? Collections.<String>emptySet() : scopes);
  }

  private static Long seconds(Object iso) {
    if (!(iso instanceof String)) {
      return null;
    }
    try {
      return Instant.parse((String) iso).getEpochSecond();
    } catch (DateTimeParseException e) {
      throw new GuardianException("UPSTREAM_UNAVAILABLE", "status: fecha inválida");
    }
  }

  private static String enc(String s) {
    try {
      return URLEncoder.encode(s, "UTF-8");
    } catch (java.io.UnsupportedEncodingException e) {
      throw new IllegalStateException(e);
    }
  }
}
