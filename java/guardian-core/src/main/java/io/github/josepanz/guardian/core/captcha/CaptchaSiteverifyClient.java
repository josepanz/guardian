package io.github.josepanz.guardian.core.captcha;

import io.github.josepanz.guardian.core.GuardianException;
import io.github.josepanz.guardian.core.http.HttpReply;
import io.github.josepanz.guardian.core.http.HttpTransport;
import io.github.josepanz.guardian.core.json.Json;
import java.io.UnsupportedEncodingException;
import java.net.URI;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;

/**
 * Cliente de {@code siteverify} compatible con Turnstile: el servidor del integrador canjea el
 * token de captcha que mandó el navegador. Es un canje de un solo uso en el servidor de captcha;
 * acá solo se interpreta la respuesta. Fallo cerrado: cualquier error de red o respuesta rara es
 * "no verificado", y se distingue {@code UPSTREAM_UNAVAILABLE} para responder 503.
 */
public final class CaptchaSiteverifyClient {

  private final HttpTransport transport;
  private final URI url;
  private final byte[] secret;

  /**
   * Crea el cliente.
   *
   * @param transport transporte HTTP
   * @param url URL de siteverify
   * @param secret secreta del sitio (se copia)
   */
  public CaptchaSiteverifyClient(HttpTransport transport, URI url, byte[] secret) {
    this.transport = transport;
    this.url = url;
    this.secret = secret.clone();
  }

  /**
   * Verifica un token.
   *
   * @param response token entregado por el widget
   * @param remoteIp IP del cliente o {@code null}
   * @param expectedAction acción esperada o {@code null} para no exigirla
   * @return {@code true} solo si el servidor confirma {@code success} (y la acción, si se exige)
   * @throws GuardianException {@code UPSTREAM_UNAVAILABLE} si no hay respuesta utilizable
   */
  public boolean verify(String response, String remoteIp, String expectedAction) {
    return verify(response, remoteIp, expectedAction, null);
  }

  /**
   * Verifica un token con una {@code idempotency_key} propia. Repetir la clave devuelve el mismo
   * éxito para el mismo token: nunca tomarla de un dato que controle el cliente final.
   *
   * @param response token entregado por el widget
   * @param remoteIp IP del cliente o {@code null}
   * @param expectedAction acción esperada o {@code null} para no exigirla
   * @param idempotencyKey clave de esta verificación o {@code null} para un UUID nuevo
   * @return {@code true} solo si el servidor confirma {@code success} (y la acción, si se exige)
   * @throws GuardianException {@code UPSTREAM_UNAVAILABLE} si no hay respuesta utilizable
   */
  public boolean verify(
      String response, String remoteIp, String expectedAction, String idempotencyKey) {
    CaptchaPolicy policy =
        CaptchaPolicy.defaults()
            .withExpectedAction(expectedAction)
            .withIdempotencyKey(idempotencyKey);
    return check(response, remoteIp, policy).success();
  }

  /**
   * Verifica un token con una política y devuelve los datos del resultado.
   *
   * @param response token entregado por el widget
   * @param remoteIp IP del cliente o {@code null}
   * @param policy exigencias
   * @return resultado
   * @throws GuardianException {@code UPSTREAM_UNAVAILABLE} si no hay respuesta utilizable (con
   *     {@link CaptchaFailMode#OPEN}, el error de red, 5xx o timeout devuelve un pase)
   */
  public CaptchaVerification check(String response, String remoteIp, CaptchaPolicy policy) {
    if (response == null || response.isEmpty() || response.length() > 4096) {
      return CaptchaVerification.rejected();
    }
    StringBuilder body = new StringBuilder();
    body.append("secret=").append(enc(new String(secret, StandardCharsets.UTF_8)));
    body.append("&response=").append(enc(response));
    if (remoteIp != null) {
      body.append("&remoteip=").append(enc(remoteIp));
    }
    String key = policy.idempotencyKey();
    body.append("&idempotency_key=").append(enc(key == null ? UUID.randomUUID().toString() : key));
    Map<String, String> headers = new LinkedHashMap<String, String>();
    headers.put("Content-Type", "application/x-www-form-urlencoded");
    headers.put("Accept", "application/json");
    HttpReply r;
    try {
      r =
          transport.execute(
              "POST", url, headers, body.toString().getBytes(StandardCharsets.US_ASCII));
      if (r.status() >= 500) {
        throw new GuardianException("UPSTREAM_UNAVAILABLE", "siteverify: HTTP " + r.status());
      }
    } catch (GuardianException e) {
      if (policy.failMode() == CaptchaFailMode.OPEN && "UPSTREAM_UNAVAILABLE".equals(e.getCode())) {
        return CaptchaVerification.failedOpen();
      }
      throw e;
    }
    if (r.status() != 200) {
      return CaptchaVerification.rejected();
    }
    Map<String, Object> json;
    try {
      json = Json.parseObject(new String(r.body(), StandardCharsets.UTF_8));
    } catch (GuardianException e) {
      throw new GuardianException("UPSTREAM_UNAVAILABLE", "siteverify: respuesta inválida");
    }
    if (!Boolean.TRUE.equals(json.get("success"))
        || !policy.accepts(json.get("action"), json.get("hostname"))) {
      return CaptchaVerification.rejected();
    }
    Object metadata = json.get("metadata");
    Object provider = metadata instanceof Map ? ((Map<?, ?>) metadata).get("provider") : null;
    return CaptchaVerification.verified(
        text(json.get("action")),
        text(json.get("hostname")),
        text(json.get("cdata")),
        text(provider));
  }

  private static String text(Object o) {
    return o instanceof String && !((String) o).isEmpty() ? (String) o : null;
  }

  private static String enc(String s) {
    try {
      return URLEncoder.encode(s, "UTF-8");
    } catch (UnsupportedEncodingException e) {
      throw new IllegalStateException(e);
    }
  }
}
