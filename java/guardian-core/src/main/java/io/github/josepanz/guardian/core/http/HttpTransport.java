package io.github.josepanz.guardian.core.http;

import java.net.URI;
import java.util.Map;

/**
 * Transporte HTTP saliente (patrón strategy): el core solo depende de esta interfaz, de modo que un
 * integrador puede sustituir la implementación por defecto (HttpURLConnection) por la de su stack.
 */
public interface HttpTransport {

  /**
   * Ejecuta una request.
   *
   * @param method método HTTP
   * @param url destino
   * @param headers headers a enviar
   * @param body cuerpo o {@code null}
   * @return la respuesta, sea cual sea su código
   * @throws io.github.josepanz.guardian.core.GuardianException {@code UPSTREAM_UNAVAILABLE} ante
   *     fallos de red o timeouts, {@code INSECURE_URL} si la política rechaza el destino
   */
  HttpReply execute(String method, URI url, Map<String, String> headers, byte[] body);
}
