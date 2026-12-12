package io.github.josepanz.guardian.core.credverify;

import io.github.josepanz.guardian.core.GuardianException;
import io.github.josepanz.guardian.core.http.HttpReply;
import io.github.josepanz.guardian.core.http.HttpTransport;
import io.github.josepanz.guardian.core.http.UrlConnectionTransport;
import io.github.josepanz.guardian.core.json.Json;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Supplier;

/**
 * Gateway + decorator de caché hacia {@code POST /v1/credentials/verify} (CREDENTIAL-VERIFY): lo
 * comparten los tres verificadores remotos. Autentica como resource server (scope {@code
 * credentials:verify}), guarda el resultado positivo de api_key y basic durante {@code
 * min(cache_ttl, 60, exp - now)} y lo invalida por {@code client_id} y {@code kid} (feed). GRS-1
 * nunca se cachea. Fallo cerrado: 5xx, timeout, 401/403/429 propios del RS o una respuesta que no
 * es exactamente {@code active: true} nunca aceptan; no hay stale-if-error.
 */
public final class RemoteCredentialClient implements Invalidatable {

  private static final int MAX_KEYS_PER_CLIENT = 64;

  private final HttpTransport transport;
  private final URI verifyUrl;
  private final Supplier<String> authorization;
  private final long configuredTtl;
  private final Clock clock;
  private final VerificationCache<VerifyResult> cache;

  /**
   * Crea el cliente.
   *
   * @param transport transporte HTTP (sin redirecciones, con timeout y tope de 256 KiB)
   * @param verifyUrl URL de {@code /v1/credentials/verify}
   * @param authorization header {@code Authorization} del RS (scope {@code credentials:verify})
   * @param cacheTtlSeconds TTL máximo de la caché positiva (se acota a 60; 0 la desactiva)
   * @param allowInsecureHttp {@code true} solo para pruebas locales (http fuera de loopback)
   * @param clock reloj
   * @throws GuardianException {@code INSECURE_URL} si la URL no es https (ni loopback)
   */
  public RemoteCredentialClient(
      HttpTransport transport,
      URI verifyUrl,
      Supplier<String> authorization,
      long cacheTtlSeconds,
      boolean allowInsecureHttp,
      Clock clock) {
    if (transport == null || verifyUrl == null || authorization == null) {
      throw new GuardianException(
          "INVALID_PARAMS", "transport, verifyUrl y authorization son obligatorios");
    }
    UrlConnectionTransport.requireSecure(verifyUrl, allowInsecureHttp);
    this.transport = transport;
    this.verifyUrl = verifyUrl;
    this.authorization = authorization;
    this.configuredTtl = Math.min(Math.max(cacheTtlSeconds, 0), 60);
    this.clock = clock;
    this.cache = new VerificationCache<VerifyResult>(10_000, MAX_KEYS_PER_CLIENT, clock);
  }

  @Override
  public void invalidate(String tag) {
    cache.invalidate(tag);
  }

  /**
   * Verifica con la caché (solo api_key y basic).
   *
   * @param req pedido ya validado
   * @return el principal si la credencial está activa
   * @throws GuardianException {@code BAD_CREDENTIAL} (400), {@code CREDENTIAL_INACTIVE}, o {@code
   *     UPSTREAM_UNAVAILABLE} ante cualquier otra respuesta
   */
  public VerifyResult verify(VerifyRequest req) {
    String cacheKey = null;
    if (!"grs1".equals(req.type()) && configuredTtl > 0) {
      cacheKey = CredentialVerify.cacheKey(req.type(), req.field("credential"));
      VerifyResult hit = cache.get(cacheKey);
      if (hit != null) {
        return hit;
      }
    }
    VerifyResult res = call(req);
    if (cacheKey != null) {
      long now = clock.millis() / 1000L;
      int ttl = CredentialVerify.cacheTtl(req.type(), now, configuredTtl, res.exp());
      int effective = Math.min(ttl, res.cacheTtl());
      if (effective > 0) {
        List<String> tags = new ArrayList<String>();
        tags.add(res.clientId());
        if (res.kid() != null) {
          tags.add(res.kid());
        }
        cache.put(cacheKey, res, tags, effective * 1000L);
      }
    }
    return res;
  }

  private VerifyResult call(VerifyRequest req) {
    Map<String, String> headers = new LinkedHashMap<String, String>();
    headers.put("Authorization", authorization.get());
    headers.put("Content-Type", "application/json");
    headers.put("Accept", "application/json");
    HttpReply r =
        transport.execute(
            "POST", verifyUrl, headers, req.toJson().getBytes(StandardCharsets.UTF_8));
    // 400: la credencial no tiene forma de credencial. 401/403/429/5xx: falla el RS o el servidor.
    if (r.status() == 400) {
      throw new GuardianException("BAD_CREDENTIAL");
    }
    if (r.status() != 200) {
      throw new GuardianException("UPSTREAM_UNAVAILABLE", "credentials/verify: HTTP " + r.status());
    }
    Map<String, Object> body;
    try {
      body = Json.parseObject(new String(r.body(), StandardCharsets.UTF_8));
    } catch (GuardianException e) {
      throw new GuardianException("UPSTREAM_UNAVAILABLE", "credentials/verify: respuesta inválida");
    }
    if (Boolean.FALSE.equals(body.get("active"))) {
      throw new GuardianException("CREDENTIAL_INACTIVE");
    }
    VerifyResult parsed = CredentialVerify.parseResult(body, req.type());
    if (parsed == null) {
      throw new GuardianException("UPSTREAM_UNAVAILABLE", "credentials/verify: respuesta inválida");
    }
    return parsed;
  }
}
