package io.github.josepanz.guardian.core.grs;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * Request HTTP tal como llega: método, target ({@code path?query}), headers (pares) y cuerpo crudo.
 */
public final class Grs1Request {

  private final String method;
  private final String target;
  private final List<String[]> headers;
  private final byte[] body;

  /**
   * Crea el request.
   *
   * @param method método HTTP
   * @param target ruta con query opcional, sin fragmento
   * @param headers pares {@code [nombre, valor]} en el orden recibido
   * @param body bytes crudos del cuerpo (vacío si no hay)
   */
  public Grs1Request(String method, String target, List<String[]> headers, byte[] body) {
    this.method = method;
    this.target = target;
    List<String[]> copy = new ArrayList<String[]>();
    for (String[] h : headers) {
      copy.add(new String[] {h[0], h[1]});
    }
    this.headers = Collections.unmodifiableList(copy);
    this.body = body.clone();
  }

  /**
   * Método.
   *
   * @return método tal como llegó
   */
  public String method() {
    return method;
  }

  /**
   * Target.
   *
   * @return {@code path?query}
   */
  public String target() {
    return target;
  }

  /**
   * Headers.
   *
   * @return lista inmutable de pares
   */
  public List<String[]> headers() {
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
