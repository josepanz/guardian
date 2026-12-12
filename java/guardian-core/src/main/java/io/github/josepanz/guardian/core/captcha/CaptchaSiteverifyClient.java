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
    if (response == null || response.isEmpty() || response.length() > 4096) {
      return false;
    }
    StringBuilder body = new StringBuilder();
    body.append("secret=").append(enc(new String(secret, StandardCharsets.UTF_8)));
    body.append("&response=").append(enc(response));
    if (remoteIp != null) {
      body.append("&remoteip=").append(enc(remoteIp));
    }
    Map<String, String> headers = new LinkedHashMap<String, String>();
    headers.put("Content-Type", "application/x-www-form-urlencoded");
    headers.put("Accept", "application/json");
    HttpReply r =
        transport.execute(
            "POST", url, headers, body.toString().getBytes(StandardCharsets.US_ASCII));
    if (r.status() >= 500) {
      throw new GuardianException("UPSTREAM_UNAVAILABLE", "siteverify: HTTP " + r.status());
    }
    if (r.status() != 200) {
      return false;
    }
    Map<String, Object> json;
    try {
      json = Json.parseObject(new String(r.body(), StandardCharsets.UTF_8));
    } catch (GuardianException e) {
      throw new GuardianException("UPSTREAM_UNAVAILABLE", "siteverify: respuesta inválida");
    }
    if (!Boolean.TRUE.equals(json.get("success"))) {
      return false;
    }
    return expectedAction == null || expectedAction.equals(json.get("action"));
  }

  private static String enc(String s) {
    try {
      return URLEncoder.encode(s, "UTF-8");
    } catch (UnsupportedEncodingException e) {
      throw new IllegalStateException(e);
    }
  }
}
