package io.github.josepanz.guardian.core.introspection;

import io.github.josepanz.guardian.core.GuardianException;
import io.github.josepanz.guardian.core.http.Digests;
import io.github.josepanz.guardian.core.http.HttpReply;
import io.github.josepanz.guardian.core.http.HttpTransport;
import io.github.josepanz.guardian.core.http.TtlCache;
import io.github.josepanz.guardian.core.json.Json;
import java.net.URI;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.function.Supplier;

/**
 * Cliente de introspección RFC 7662 (modo {@code reference}). Solo se cachean respuestas activas, y
 * hasta el menor entre el TTL configurado y el {@code exp} del token; lo inactivo nunca se cachea
 * (un token revocado deja de servir en la siguiente consulta tras vencer la caché). La clave de la
 * caché es un hash del token. Fallo cerrado: sin respuesta 200 válida no hay acceso.
 */
public final class IntrospectionClient {

  private final HttpTransport transport;
  private final URI endpoint;
  private final Supplier<String> authorization;
  private final long ttlMillis;
  private final Clock clock;
  private final TtlCache<Map<String, Object>> cache;

  /**
   * Crea el cliente.
   *
   * @param transport transporte HTTP
   * @param endpoint URL de {@code /oauth2/introspect}
   * @param authorization valor del header {@code Authorization} del cliente confidencial
   * @param cacheTtl vida máxima de una respuesta activa en caché (cero desactiva la caché)
   * @param clock reloj
   */
  public IntrospectionClient(
      HttpTransport transport,
      URI endpoint,
      Supplier<String> authorization,
      Duration cacheTtl,
      Clock clock) {
    this.transport = transport;
    this.endpoint = endpoint;
    this.authorization = authorization;
    this.ttlMillis = cacheTtl.toMillis();
    this.clock = clock;
    this.cache = new TtlCache<Map<String, Object>>(2048, clock);
  }

  /**
   * Introspecciona un token.
   *
   * @param token token presentado
   * @return los claims de la respuesta activa
   * @throws GuardianException {@code TOKEN_INACTIVE} si no está activo; {@code
   *     UPSTREAM_UNAVAILABLE} si el servidor no responde bien
   */
  public Map<String, Object> introspect(String token) {
    String key = Digests.sha256Hex(token);
    TtlCache.Hit<Map<String, Object>> hit = cache.get(key);
    if (hit != null) {
      return hit.value();
    }
    Map<String, String> headers = new LinkedHashMap<String, String>();
    headers.put("Authorization", authorization.get());
    headers.put("Content-Type", "application/x-www-form-urlencoded");
    headers.put("Accept", "application/json");
    byte[] body = form(token).getBytes(StandardCharsets.US_ASCII);
    HttpReply r = transport.execute("POST", endpoint, headers, body);
    if (r.status() != 200) {
      throw new GuardianException("UPSTREAM_UNAVAILABLE", "introspección: HTTP " + r.status());
    }
    Map<String, Object> claims =
        Collections.unmodifiableMap(Json.parseObject(new String(r.body(), StandardCharsets.UTF_8)));
    if (!Boolean.TRUE.equals(claims.get("active"))) {
      throw new GuardianException("TOKEN_INACTIVE");
    }
    long ttl = ttlMillis;
    Object exp = claims.get("exp");
    if (exp instanceof Long) {
      ttl = Math.min(ttl, (Long) exp * 1000L - clock.millis());
    }
    cache.put(key, claims, ttl);
    return claims;
  }

  private static String form(String token) {
    try {
      return "token=" + URLEncoder.encode(token, "UTF-8") + "&token_type_hint=access_token";
    } catch (java.io.UnsupportedEncodingException e) {
      throw new IllegalStateException(e);
    }
  }
}
