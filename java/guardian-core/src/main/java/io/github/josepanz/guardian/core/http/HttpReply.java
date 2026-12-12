package io.github.josepanz.guardian.core.http;

import java.util.Collections;
import java.util.List;
import java.util.Map;

/** Respuesta HTTP mínima (estado, headers y cuerpo ya acotado). Inmutable. */
public final class HttpReply {

  private final int status;
  private final Map<String, List<String>> headers;
  private final byte[] body;

  /**
   * Crea la respuesta.
   *
   * @param status código HTTP
   * @param headers headers recibidos
   * @param body cuerpo (se copia)
   */
  public HttpReply(int status, Map<String, List<String>> headers, byte[] body) {
    this.status = status;
    this.headers = Collections.unmodifiableMap(headers);
    this.body = body.clone();
  }

  /**
   * Código HTTP.
   *
   * @return estado
   */
  public int status() {
    return status;
  }

  /**
   * Headers.
   *
   * @return mapa inmutable
   */
  public Map<String, List<String>> headers() {
    return headers;
  }

  /**
   * Cuerpo.
   *
   * @return copia de los bytes
   */
  public byte[] body() {
    return body.clone();
  }
}
