package io.github.josepanz.guardian.client;

import java.net.URI;
import java.util.Map;
import java.util.TreeMap;

/**
 * Request saliente mutable que las {@link AuthStrategy} decoran (patrón decorator sobre el
 * transporte). Los nombres de header no distinguen mayúsculas.
 */
public final class OutboundRequest {

  private final String method;
  private final URI uri;
  private final Map<String, String> headers =
      new TreeMap<String, String>(String.CASE_INSENSITIVE_ORDER);
  private final byte[] body;

  /**
   * Crea la request.
   *
   * @param method método HTTP
   * @param uri destino (con el path y query ya codificados)
   * @param headers headers iniciales
   * @param body cuerpo o {@code null}
   */
  public OutboundRequest(String method, URI uri, Map<String, String> headers, byte[] body) {
    this.method = method;
    this.uri = uri;
    this.headers.putAll(headers);
    this.body = body == null ? new byte[0] : body.clone();
  }

  /**
   * Método.
   *
   * @return método HTTP
   */
  public String method() {
    return method;
  }

  /**
   * Destino.
   *
   * @return URI
   */
  public URI uri() {
    return uri;
  }

  /**
   * Headers (mutable, sin distinguir mayúsculas).
   *
   * @return mapa vivo
   */
  public Map<String, String> headers() {
    return headers;
  }

  /**
   * Cuerpo.
   *
   * @return copia de los bytes (vacío si no hay)
   */
  public byte[] body() {
    return body.clone();
  }
}
