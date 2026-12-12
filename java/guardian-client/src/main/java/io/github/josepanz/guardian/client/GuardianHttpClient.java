package io.github.josepanz.guardian.client;

import io.github.josepanz.guardian.core.http.HttpReply;
import io.github.josepanz.guardian.core.http.HttpTransport;
import io.github.josepanz.guardian.core.http.UrlConnectionTransport;
import java.net.URI;
import java.util.Collections;
import java.util.Map;

/**
 * Cliente HTTP saliente base sobre {@code HttpURLConnection} (Java 8): aplica la {@link
 * AuthStrategy} a cada request y, si el servicio responde 401 y la estrategia es renovable (token o
 * firma), invalida y reintenta UNA vez.
 */
public final class GuardianHttpClient {

  private final HttpTransport transport;
  private final AuthStrategy auth;

  /**
   * Crea el cliente con el transporte por defecto.
   *
   * @param auth estrategia de autenticación
   */
  public GuardianHttpClient(AuthStrategy auth) {
    this(new UrlConnectionTransport(), auth);
  }

  /**
   * Crea el cliente.
   *
   * @param transport transporte HTTP
   * @param auth estrategia de autenticación
   */
  public GuardianHttpClient(HttpTransport transport, AuthStrategy auth) {
    this.transport = transport;
    this.auth = auth;
  }

  /**
   * GET.
   *
   * @param uri destino
   * @return respuesta
   */
  public HttpReply get(URI uri) {
    return send("GET", uri, Collections.<String, String>emptyMap(), null);
  }

  /**
   * Envía una request autenticada.
   *
   * @param method método
   * @param uri destino
   * @param headers headers propios
   * @param body cuerpo o {@code null}
   * @return respuesta
   */
  public HttpReply send(String method, URI uri, Map<String, String> headers, byte[] body) {
    HttpReply reply = once(method, uri, headers, body);
    if (reply.status() == 401 && auth.refreshable()) {
      auth.invalidate();
      reply = once(method, uri, headers, body);
    }
    return reply;
  }

  private HttpReply once(String method, URI uri, Map<String, String> headers, byte[] body) {
    OutboundRequest r = new OutboundRequest(method, uri, headers, body);
    auth.apply(r);
    return transport.execute(method, uri, r.headers(), body);
  }
}
