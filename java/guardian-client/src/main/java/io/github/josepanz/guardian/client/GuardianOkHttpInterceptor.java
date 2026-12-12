package io.github.josepanz.guardian.client;

import java.io.IOException;
import java.util.LinkedHashMap;
import java.util.Map;
import okhttp3.Interceptor;
import okhttp3.Request;
import okhttp3.RequestBody;
import okhttp3.Response;
import okio.Buffer;

/**
 * Interceptor OkHttp opcional (adapter de {@link AuthStrategy}): OkHttp no es dependencia
 * transitiva, así que esta clase solo se carga si el consumidor ya lo usa. Solo lee el cuerpo si la
 * estrategia lo necesita (GRS-1).
 */
public final class GuardianOkHttpInterceptor implements Interceptor {

  private final AuthStrategy auth;

  /**
   * Crea el interceptor.
   *
   * @param auth estrategia de autenticación
   */
  public GuardianOkHttpInterceptor(AuthStrategy auth) {
    this.auth = auth;
  }

  @Override
  public Response intercept(Chain chain) throws IOException {
    Request original = chain.request();
    Map<String, String> headers = new LinkedHashMap<String, String>();
    for (String name : original.headers().names()) {
      headers.put(name, original.header(name));
    }
    byte[] body = null;
    RequestBody rb = original.body();
    if (rb != null && rb.contentType() != null && !headers.containsKey("Content-Type")) {
      // OkHttp lo agrega después de los interceptores de aplicación; se anticipa para poder
      // firmarlo.
      headers.put("Content-Type", rb.contentType().toString());
    }
    if (auth.needsBody() && rb != null) {
      Buffer buf = new Buffer();
      rb.writeTo(buf);
      body = buf.readByteArray();
    }
    OutboundRequest out =
        new OutboundRequest(original.method(), original.url().uri(), headers, body);
    auth.apply(out);
    Request.Builder b = original.newBuilder();
    for (Map.Entry<String, String> h : out.headers().entrySet()) {
      b.header(h.getKey(), h.getValue());
    }
    Response response = chain.proceed(b.build());
    if (response.code() == 401 && auth.refreshable()) {
      response.close();
      auth.invalidate();
      OutboundRequest retry =
          new OutboundRequest(original.method(), original.url().uri(), headers, body);
      auth.apply(retry);
      Request.Builder rb2 = original.newBuilder();
      for (Map.Entry<String, String> h : retry.headers().entrySet()) {
        rb2.header(h.getKey(), h.getValue());
      }
      return chain.proceed(rb2.build());
    }
    return response;
  }
}
