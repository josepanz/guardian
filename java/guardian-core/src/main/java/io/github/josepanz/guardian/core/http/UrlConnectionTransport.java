package io.github.josepanz.guardian.core.http;

import io.github.josepanz.guardian.core.GuardianException;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URI;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Implementación de {@link HttpTransport} sobre {@link HttpURLConnection} (disponible en Java 8).
 * Controles de SSRF y robustez: solo https (http únicamente hacia loopback o con {@code
 * allowInsecureHttp}), sin seguir redirecciones, timeouts y tope de tamaño de respuesta.
 */
public final class UrlConnectionTransport implements HttpTransport {

  private static final int DEFAULT_TIMEOUT_MS = 5000;
  private static final int DEFAULT_MAX_BYTES = 1 << 20;

  private final int connectTimeoutMs;
  private final int readTimeoutMs;
  private final int maxBytes;
  private final boolean allowInsecureHttp;

  /** Transporte con valores por defecto (5 s de timeout, 1 MiB máximo, solo https). */
  public UrlConnectionTransport() {
    this(DEFAULT_TIMEOUT_MS, DEFAULT_TIMEOUT_MS, DEFAULT_MAX_BYTES, false);
  }

  /**
   * Crea el transporte.
   *
   * @param connectTimeoutMs timeout de conexión
   * @param readTimeoutMs timeout de lectura
   * @param maxBytes tope del cuerpo de la respuesta
   * @param allowInsecureHttp {@code true} para aceptar http hacia cualquier host (solo desarrollo)
   */
  public UrlConnectionTransport(
      int connectTimeoutMs, int readTimeoutMs, int maxBytes, boolean allowInsecureHttp) {
    this.connectTimeoutMs = connectTimeoutMs;
    this.readTimeoutMs = readTimeoutMs;
    this.maxBytes = maxBytes;
    this.allowInsecureHttp = allowInsecureHttp;
  }

  @Override
  public HttpReply execute(String method, URI url, Map<String, String> headers, byte[] body) {
    checkUrl(url);
    HttpURLConnection c = null;
    try {
      c = (HttpURLConnection) url.toURL().openConnection();
      c.setInstanceFollowRedirects(false);
      c.setConnectTimeout(connectTimeoutMs);
      c.setReadTimeout(readTimeoutMs);
      c.setRequestMethod(method);
      for (Map.Entry<String, String> h : headers.entrySet()) {
        c.setRequestProperty(h.getKey(), h.getValue());
      }
      if (body != null) {
        c.setDoOutput(true);
        c.setFixedLengthStreamingMode(body.length);
        OutputStream out = c.getOutputStream();
        try {
          out.write(body);
        } finally {
          out.close();
        }
      }
      int status = c.getResponseCode();
      InputStream in = status >= 400 ? c.getErrorStream() : c.getInputStream();
      byte[] payload = in == null ? new byte[0] : readBounded(in);
      Map<String, List<String>> reply = new LinkedHashMap<String, List<String>>();
      for (Map.Entry<String, List<String>> e : c.getHeaderFields().entrySet()) {
        if (e.getKey() != null) {
          reply.put(e.getKey().toLowerCase(Locale.ROOT), new ArrayList<String>(e.getValue()));
        }
      }
      return new HttpReply(status, reply, payload);
    } catch (IOException e) {
      throw new GuardianException("UPSTREAM_UNAVAILABLE", e.getClass().getSimpleName());
    } finally {
      if (c != null) {
        c.disconnect();
      }
    }
  }

  private void checkUrl(URI url) {
    requireSecure(url, allowInsecureHttp);
  }

  /**
   * Política de URL saliente: https siempre; http solo hacia loopback o con el modo explícito de
   * pruebas locales.
   *
   * @param url destino
   * @param allowInsecureHttp {@code true} para aceptar http hacia cualquier host
   * @throws GuardianException {@code INSECURE_URL} si el destino no cumple
   */
  public static void requireSecure(URI url, boolean allowInsecureHttp) {
    String scheme = url.getScheme();
    String host = url.getHost();
    if (host == null || scheme == null) {
      throw new GuardianException("INSECURE_URL");
    }
    boolean https = "https".equalsIgnoreCase(scheme);
    boolean http = "http".equalsIgnoreCase(scheme);
    if (https) {
      return;
    }
    if (http && (allowInsecureHttp || isLoopback(host))) {
      return;
    }
    throw new GuardianException("INSECURE_URL");
  }

  private static boolean isLoopback(String host) {
    return "localhost".equalsIgnoreCase(host) || "127.0.0.1".equals(host) || "[::1]".equals(host);
  }

  private byte[] readBounded(InputStream in) throws IOException {
    try {
      ByteArrayOutputStream out = new ByteArrayOutputStream();
      byte[] buf = new byte[4096];
      int n;
      while ((n = in.read(buf)) > 0) {
        if (out.size() + n > maxBytes) {
          throw new GuardianException("UPSTREAM_UNAVAILABLE", "respuesta demasiado grande");
        }
        out.write(buf, 0, n);
      }
      return out.toByteArray();
    } finally {
      in.close();
    }
  }
}
