package io.github.josepanz.guardian.servlet.jakarta.testing;

import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;

/** HttpServer embebido del JDK para simular al auth-server; se cierra con {@link #close()}. */
public final class StubServer implements AutoCloseable {

  /** Respuesta programada. */
  public static final class Reply {
    final int status;
    final String body;

    public Reply(int status, String body) {
      this.status = status;
      this.body = body;
    }
  }

  /** Lo que recibió una request. */
  public static final class Seen {
    public final String method;
    public final String uri;
    public final Map<String, String> headers;
    public final String body;

    Seen(String method, String uri, Map<String, String> headers, String body) {
      this.method = method;
      this.uri = uri;
      this.headers = headers;
      this.body = body;
    }
  }

  /** Lógica de un endpoint. */
  public interface Handler {
    Reply handle(Seen request);
  }

  private final HttpServer server;
  private final Map<String, AtomicInteger> hits = new ConcurrentHashMap<String, AtomicInteger>();
  private final List<Seen> seen = Collections.synchronizedList(new ArrayList<Seen>());

  public StubServer() {
    try {
      server = HttpServer.create(new InetSocketAddress(InetAddress.getByName("127.0.0.1"), 0), 0);
    } catch (IOException e) {
      throw new IllegalStateException(e);
    }
  }

  public StubServer on(final String path, final Handler handler) {
    hits.put(path, new AtomicInteger());
    server.createContext(
        path,
        exchange -> {
          byte[] in = readAll(exchange.getRequestBody());
          Map<String, String> h = new HashMap<String, String>();
          exchange.getRequestHeaders().forEach((k, v) -> h.put(k.toLowerCase(), v.get(0)));
          Seen s =
              new Seen(
                  exchange.getRequestMethod(),
                  exchange.getRequestURI().toString(),
                  h,
                  new String(in, StandardCharsets.UTF_8));
          hits.get(path).incrementAndGet();
          seen.add(s);
          Reply r = handler.handle(s);
          byte[] out = r.body.getBytes(StandardCharsets.UTF_8);
          exchange.getResponseHeaders().add("Content-Type", "application/json");
          exchange.sendResponseHeaders(r.status, out.length == 0 ? -1 : out.length);
          if (out.length > 0) {
            OutputStream os = exchange.getResponseBody();
            os.write(out);
            os.close();
          }
          exchange.close();
        });
    return this;
  }

  public StubServer start() {
    server.start();
    return this;
  }

  public String url(String path) {
    return "http://127.0.0.1:" + server.getAddress().getPort() + path;
  }

  public int hits(String path) {
    return hits.get(path).get();
  }

  public Seen last() {
    return seen.get(seen.size() - 1);
  }

  @Override
  public void close() {
    server.stop(0);
  }

  private static byte[] readAll(java.io.InputStream in) throws IOException {
    java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
    byte[] b = new byte[2048];
    int n;
    while ((n = in.read(b)) > 0) {
      out.write(b, 0, n);
    }
    return out.toByteArray();
  }
}
