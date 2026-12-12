package io.github.josepanz.guardian.client;

import io.github.josepanz.guardian.core.grs.Grs1;
import io.github.josepanz.guardian.core.grs.Grs1Key;
import io.github.josepanz.guardian.core.grs.Grs1Request;
import java.net.URI;
import java.time.Clock;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;

/**
 * Estrategia {@code grs1}: firma el request con GRS-1 (HMAC o asimétrica) delegando todo el
 * canonical y la firma en el core. Firma {@code host} y los headers adicionales indicados. No
 * especificar el puerto por defecto (80/443) en la URL: el {@code host} firmado es el que envía el
 * cliente HTTP.
 */
public final class Grs1Auth implements AuthStrategy {

  private final String kid;
  private final Grs1Key key;
  private final List<String> signedHeaders;
  private final Clock clock;

  /**
   * Crea la estrategia.
   *
   * @param kid kid de la clave registrada en el servidor
   * @param key clave de firma
   * @param extraSignedHeaders headers (minúscula) a firmar además de {@code host}, p. ej. {@code
   *     content-type}
   */
  public Grs1Auth(String kid, Grs1Key key, String... extraSignedHeaders) {
    this(kid, key, Clock.systemUTC(), extraSignedHeaders);
  }

  /**
   * Crea la estrategia con reloj inyectado.
   *
   * @param kid kid de la clave
   * @param key clave de firma
   * @param clock reloj
   * @param extraSignedHeaders headers adicionales a firmar
   */
  public Grs1Auth(String kid, Grs1Key key, Clock clock, String... extraSignedHeaders) {
    this.kid = kid;
    this.key = key;
    this.clock = clock;
    List<String> names = new ArrayList<String>();
    names.add("host");
    names.addAll(Arrays.asList(extraSignedHeaders));
    this.signedHeaders = names;
  }

  @Override
  public void apply(OutboundRequest request) {
    URI uri = request.uri();
    String host = uri.getHost();
    int port = uri.getPort();
    boolean dflt =
        ("https".equals(uri.getScheme()) && port == 443)
            || ("http".equals(uri.getScheme()) && port == 80);
    String hostHeader = port == -1 || dflt ? host : host + ":" + port;
    List<String[]> headers = new ArrayList<String[]>();
    headers.add(new String[] {"host", hostHeader});
    for (Map.Entry<String, String> e : request.headers().entrySet()) {
      headers.add(new String[] {e.getKey(), e.getValue()});
    }
    String target = uri.getRawPath() + (uri.getRawQuery() == null ? "" : "?" + uri.getRawQuery());
    Grs1Request g = new Grs1Request(request.method(), target, headers, request.body());
    long ts = clock.millis() / 1000L;
    request
        .headers()
        .put("Authorization", Grs1.sign(key, kid, ts, g, signedHeaders).authorization());
  }

  @Override
  public boolean needsBody() {
    return true;
  }

  @Override
  public boolean refreshable() {
    return true; // un 401 por reloj o nonce se resuelve firmando de nuevo
  }

  @Override
  public String toString() {
    return "Grs1Auth[kid=" + kid + ", key=***]";
  }
}
