package io.github.josepanz.guardian.core.feed;

import io.github.josepanz.guardian.core.GuardianException;
import io.github.josepanz.guardian.core.credverify.Invalidatable;
import io.github.josepanz.guardian.core.http.HttpReply;
import io.github.josepanz.guardian.core.http.HttpTransport;
import io.github.josepanz.guardian.core.http.UrlConnectionTransport;
import io.github.josepanz.guardian.core.json.Json;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;
import java.util.function.Supplier;

/**
 * Consumidor del feed de revocaciones (CREDENTIAL-VERIFY §8). Patrón observer con dos transportes:
 * push por SSE ({@code .../revocations/stream}, con {@code Last-Event-ID}) y polling de respaldo
 * ({@code ?since=<seq>}). Cada evento invalida por {@code kid} y {@code clientId} las cachés
 * registradas. El stream reconecta con backoff {@code min(30 s, 1 s x 2^n)} con jitter de +-20 %;
 * mientras NO está conectado, el polling cubre el hueco, y al (re)conectar se hace una pasada para
 * no perder lo ocurrido entre medio. Si el feed falla no se extiende nunca el TTL de la caché. Los
 * hilos son daemon; {@link #close()} los detiene y espera.
 */
public final class RevocationFeed implements AutoCloseable {

  private static final int PAGE = 500;
  private static final int MAX_LINE_BYTES = 64 * 1024;

  private final URI feedUrl;
  private final URI streamUrl;
  private final Supplier<String> authorization;
  private final List<Invalidatable> targets;
  private final HttpTransport transport;
  private final long pollIntervalMillis;
  private final long backoffBaseMillis;
  private final long backoffMaxMillis;
  private final int idleTimeoutMillis;
  private final int connectTimeoutMillis;
  private final Consumer<Throwable> onError;
  private final Random random;
  private final boolean allowInsecureHttp;

  private final Object lock = new Object();
  private long since;
  private volatile boolean connected;
  private volatile boolean running;
  private volatile HttpURLConnection current;
  private Thread streamThread;
  private ScheduledExecutorService poller;

  private RevocationFeed(Builder b) {
    this.feedUrl = b.feedUrl;
    this.streamUrl = b.streamUrl;
    this.authorization = b.authorization;
    this.targets = new ArrayList<Invalidatable>(b.targets);
    this.transport = b.transport;
    this.since = b.since;
    this.pollIntervalMillis = b.pollIntervalMillis;
    this.backoffBaseMillis = b.backoffBaseMillis;
    this.backoffMaxMillis = b.backoffMaxMillis;
    this.idleTimeoutMillis = b.idleTimeoutMillis;
    this.connectTimeoutMillis = b.connectTimeoutMillis;
    this.onError = b.onError;
    this.random = b.random;
    this.allowInsecureHttp = b.allowInsecureHttp;
    UrlConnectionTransport.requireSecure(feedUrl, allowInsecureHttp);
    if (streamUrl != null) {
      UrlConnectionTransport.requireSecure(streamUrl, allowInsecureHttp);
    }
  }

  /**
   * Inicia un builder.
   *
   * @param feedUrl URL del polling ({@code /v1/credentials/revocations})
   * @param authorization header {@code Authorization} del RS (scope {@code credentials:read})
   * @return builder
   */
  public static Builder builder(URI feedUrl, Supplier<String> authorization) {
    return new Builder(feedUrl, authorization);
  }

  /** Builder del feed. */
  public static final class Builder {
    private final URI feedUrl;
    private final Supplier<String> authorization;
    private URI streamUrl;
    private final List<Invalidatable> targets = new ArrayList<Invalidatable>();
    private HttpTransport transport = new UrlConnectionTransport();
    private long since;
    private long pollIntervalMillis = 5000;
    private long backoffBaseMillis = 1000;
    private long backoffMaxMillis = 30000;
    private int idleTimeoutMillis = 60000;
    private int connectTimeoutMillis = 5000;
    private Consumer<Throwable> onError =
        new Consumer<Throwable>() {
          @Override
          public void accept(Throwable t) {
            // por defecto se ignora
          }
        };
    private Random random = new Random();
    private boolean allowInsecureHttp;

    Builder(URI feedUrl, Supplier<String> authorization) {
      if (feedUrl == null || authorization == null) {
        throw new GuardianException("INVALID_PARAMS", "feedUrl y authorization son obligatorios");
      }
      this.feedUrl = feedUrl;
      this.authorization = authorization;
    }

    /**
     * URL del push SSE; sin ella, solo polling.
     *
     * @param url {@code /v1/credentials/revocations/stream}
     * @return este builder
     */
    public Builder streamUrl(URI url) {
      this.streamUrl = url;
      return this;
    }

    /**
     * Agrega una caché a invalidar.
     *
     * @param target destino de las invalidaciones
     * @return este builder
     */
    public Builder target(Invalidatable target) {
      this.targets.add(target);
      return this;
    }

    /**
     * Transporte del polling (por defecto {@link UrlConnectionTransport}).
     *
     * @param t transporte
     * @return este builder
     */
    public Builder transport(HttpTransport t) {
      this.transport = t;
      return this;
    }

    /**
     * Posición inicial.
     *
     * @param seq último {@code seq} aplicado (0 = desde el principio)
     * @return este builder
     */
    public Builder since(long seq) {
      this.since = seq;
      return this;
    }

    /**
     * Intervalo del polling mientras no hay stream.
     *
     * @param millis milisegundos (default 5000)
     * @return este builder
     */
    public Builder pollIntervalMillis(long millis) {
      this.pollIntervalMillis = millis;
      return this;
    }

    /**
     * Backoff de reconexión: {@code min(max, base x 2^n)} con jitter de +-20 %.
     *
     * @param baseMillis base (default 1000)
     * @param maxMillis tope (default 30000)
     * @return este builder
     */
    public Builder backoff(long baseMillis, long maxMillis) {
      this.backoffBaseMillis = baseMillis;
      this.backoffMaxMillis = maxMillis;
      return this;
    }

    /**
     * Si el stream no entrega nada (ni latidos) en este tiempo, se reconecta.
     *
     * @param millis milisegundos (default 60000)
     * @return este builder
     */
    public Builder idleTimeoutMillis(int millis) {
      this.idleTimeoutMillis = millis;
      return this;
    }

    /**
     * Callback de fallos de polling o stream (sin secretos).
     *
     * @param c callback
     * @return este builder
     */
    public Builder onError(Consumer<Throwable> c) {
      this.onError = c;
      return this;
    }

    /**
     * Aleatoriedad del jitter (tests).
     *
     * @param r generador
     * @return este builder
     */
    public Builder random(Random r) {
      this.random = r;
      return this;
    }

    /**
     * Acepta http fuera de loopback (solo pruebas locales).
     *
     * @param allow {@code true} para aceptarlo
     * @return este builder
     */
    public Builder allowInsecureHttp(boolean allow) {
      this.allowInsecureHttp = allow;
      return this;
    }

    /**
     * Construye el feed (sin iniciarlo).
     *
     * @return feed
     */
    public RevocationFeed build() {
      return new RevocationFeed(this);
    }
  }

  /**
   * Último {@code seq} aplicado.
   *
   * @return posición
   */
  public long position() {
    synchronized (lock) {
      return since;
    }
  }

  /**
   * Estado del stream.
   *
   * @return {@code true} mientras el stream SSE está conectado (el polling se suspende)
   */
  public boolean isStreaming() {
    return connected;
  }

  /**
   * Retardo de reconexión del intento {@code n}.
   *
   * @param attempt contador de fallos consecutivos (0 en el primero)
   * @return milisegundos: {@code min(max, base x 2^n)} con jitter de +-20 %
   */
  long delayMillis(int attempt) {
    double exp = Math.min((double) backoffMaxMillis, backoffBaseMillis * Math.pow(2, attempt));
    double jitter = 1 + (random.nextDouble() * 0.4 - 0.2);
    return Math.round(exp * jitter);
  }

  private void apply(Map<String, Object> ev) {
    for (String field : new String[] {"kid", "clientId"}) {
      Object tag = ev.get(field);
      if (tag instanceof String) {
        for (Invalidatable t : targets) {
          t.invalidate((String) tag);
        }
      }
    }
    Object seq = ev.get("seq");
    if (seq instanceof Long) {
      synchronized (lock) {
        if ((Long) seq > since) {
          since = (Long) seq;
        }
      }
    }
  }

  /**
   * Una pasada del feed con paginación hasta vaciarlo.
   *
   * @return cuántos eventos aplicó
   * @throws GuardianException {@code UPSTREAM_UNAVAILABLE} ante cualquier respuesta inesperada
   */
  @SuppressWarnings("unchecked")
  public int pollOnce() {
    int applied = 0;
    for (; ; ) {
      String url = feedUrl + (feedUrl.getQuery() == null ? "?" : "&") + "since=" + position();
      Map<String, String> headers = new LinkedHashMap<String, String>();
      headers.put("Authorization", authorization.get());
      headers.put("Accept", "application/json");
      HttpReply r = transport.execute("GET", URI.create(url), headers, null);
      if (r.status() != 200) {
        throw new GuardianException("UPSTREAM_UNAVAILABLE", "feed: HTTP " + r.status());
      }
      Object events = Json.parseObject(new String(r.body(), StandardCharsets.UTF_8)).get("events");
      if (!(events instanceof List)) {
        throw new GuardianException("UPSTREAM_UNAVAILABLE", "feed: respuesta inválida");
      }
      for (Object ev : (List<?>) events) {
        if (ev instanceof Map) {
          apply((Map<String, Object>) ev);
          applied++;
        }
      }
      if (((List<?>) events).size() < PAGE) {
        return applied;
      }
    }
  }

  /** Inicia el polling de respaldo y, con {@code streamUrl}, el push. Idempotente. */
  public synchronized void start() {
    if (running) {
      return;
    }
    running = true;
    poller =
        Executors.newSingleThreadScheduledExecutor(
            new ThreadFactory() {
              @Override
              public Thread newThread(Runnable r) {
                Thread t = new Thread(r, "guardian-revocation-poll");
                t.setDaemon(true);
                return t;
              }
            });
    poller.scheduleWithFixedDelay(
        new Runnable() {
          @Override
          public void run() {
            if (!running || connected) {
              return;
            }
            try {
              pollOnce();
            } catch (RuntimeException e) {
              report(e);
            }
          }
        },
        0,
        pollIntervalMillis,
        TimeUnit.MILLISECONDS);
    if (streamUrl != null) {
      streamThread =
          new Thread(
              new Runnable() {
                @Override
                public void run() {
                  streamLoop();
                }
              },
              "guardian-revocation-stream");
      streamThread.setDaemon(true);
      streamThread.start();
    }
  }

  /** Detiene el polling y el stream y espera a que terminen los hilos. */
  public void stop() {
    Thread t;
    ScheduledExecutorService p;
    synchronized (this) {
      if (!running) {
        return;
      }
      running = false;
      t = streamThread;
      p = poller;
      streamThread = null;
      poller = null;
    }
    connected = false;
    synchronized (lock) {
      lock.notifyAll();
    }
    HttpURLConnection c = current;
    if (c != null) {
      c.disconnect();
    }
    if (p != null) {
      p.shutdownNow();
    }
    try {
      if (t != null) {
        t.interrupt();
        t.join(5000);
      }
      if (p != null) {
        p.awaitTermination(5, TimeUnit.SECONDS);
      }
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
    }
  }

  @Override
  public void close() {
    stop();
  }

  private void report(Throwable t) {
    if (running) {
      try {
        onError.accept(t);
      } catch (RuntimeException ignored) {
        // el callback del integrador no debe matar el hilo
      }
    }
  }

  private void streamLoop() {
    int attempt = 0;
    while (running) {
      final int[] resets = {0};
      try {
        connect(resets);
      } catch (IOException | RuntimeException e) {
        report(e);
      }
      connected = false;
      if (resets[0] > 0) {
        attempt = 0;
      }
      if (!running) {
        break;
      }
      long wait = delayMillis(attempt);
      attempt = Math.min(attempt + 1, 30);
      long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(wait);
      synchronized (lock) {
        while (running) {
          long left = TimeUnit.NANOSECONDS.toMillis(deadline - System.nanoTime());
          if (left <= 0) {
            break;
          }
          try {
            lock.wait(left);
          } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return;
          }
        }
      }
    }
  }

  private void connect(int[] resets) throws IOException {
    HttpURLConnection c = (HttpURLConnection) streamUrl.toURL().openConnection();
    current = c;
    try {
      c.setInstanceFollowRedirects(false);
      c.setConnectTimeout(connectTimeoutMillis);
      c.setReadTimeout(idleTimeoutMillis);
      c.setRequestMethod("GET");
      c.setRequestProperty("Authorization", authorization.get());
      c.setRequestProperty("Accept", "text/event-stream");
      long last = position();
      if (last > 0) {
        c.setRequestProperty("Last-Event-ID", String.valueOf(last));
      }
      if (c.getResponseCode() != 200) {
        throw new GuardianException("UPSTREAM_UNAVAILABLE", "stream: HTTP " + c.getResponseCode());
      }
      if (!running) {
        return;
      }
      connected = true;
      resets[0]++;
      // Cubre lo ocurrido entre el último evento y la conexión (el push solo trae lo nuevo).
      try {
        pollOnce();
      } catch (RuntimeException e) {
        report(e);
      }
      readEvents(new java.io.BufferedInputStream(c.getInputStream()));
    } finally {
      c.disconnect();
      current = null;
    }
  }

  @SuppressWarnings("unchecked")
  private void readEvents(InputStream in) throws IOException {
    SseParser parser = new SseParser();
    String line;
    while (running && (line = readLine(in)) != null) {
      SseParser.Event ev = parser.line(line);
      if (ev == null) {
        continue;
      }
      if ("reconnect".equals(ev.event())) {
        return;
      }
      if (!"revocation".equals(ev.event())) {
        continue;
      }
      try {
        Object data = Json.parse(ev.data());
        if (data instanceof Map) {
          apply((Map<String, Object>) data);
        }
      } catch (GuardianException e) {
        // evento mal formado: se ignora; el polling de respaldo lo corrige
      }
    }
  }

  /** Lee una línea (LF, CRLF o CR) con tope de tamaño; {@code null} al cerrarse el stream. */
  private static String readLine(InputStream in) throws IOException {
    ByteArrayOutputStream buf = new ByteArrayOutputStream();
    int b;
    while ((b = in.read()) >= 0) {
      if (b == '\n') {
        return buf.toString("UTF-8");
      }
      if (b == '\r') {
        continue; // CRLF; un CR suelto no se usa en este feed
      }
      if (buf.size() >= MAX_LINE_BYTES) {
        throw new GuardianException("UPSTREAM_UNAVAILABLE", "stream: línea demasiado larga");
      }
      buf.write(b);
    }
    return null;
  }
}
