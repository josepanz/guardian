package io.github.josepanz.guardian.core.feed;

import static org.assertj.core.api.Assertions.assertThat;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import io.github.josepanz.guardian.core.credverify.Invalidatable;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Random;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/** Feed de revocaciones contra un {@code HttpServer} del JDK que simula el SSE y el polling. */
class RevocationFeedTest {

  private HttpServer server;
  private java.util.concurrent.ExecutorService pool;
  private final List<String> tags = new CopyOnWriteArrayList<String>();
  private final List<String> lastEventIds = new CopyOnWriteArrayList<String>();
  private final List<String> authHeaders = new CopyOnWriteArrayList<String>();
  private final AtomicInteger streams = new AtomicInteger();
  private final AtomicInteger polls = new AtomicInteger();
  private volatile String pollBody = "{\"events\":[],\"nextSince\":0}";
  private volatile int streamStatus = 200;
  private volatile String[] streamScript = {};
  private volatile boolean holdOpen = false;
  private final CountDownLatch release = new CountDownLatch(1);
  private final Invalidatable sink = tag -> tags.add(tag);

  @BeforeEach
  void up() throws IOException {
    server = HttpServer.create(new InetSocketAddress(InetAddress.getByName("127.0.0.1"), 0), 0);
    server.createContext("/v1/credentials/revocations/stream", this::stream);
    server.createContext(
        "/v1/credentials/revocations",
        ex -> {
          polls.incrementAndGet();
          reply(ex, 200, pollBody);
        });
    pool =
        java.util.concurrent.Executors.newCachedThreadPool(
            r -> {
              Thread t = new Thread(r, "test-feed-server");
              t.setDaemon(true);
              return t;
            });
    server.setExecutor(pool);
    server.start();
  }

  private void stream(HttpExchange ex) throws IOException {
    streams.incrementAndGet();
    String last = ex.getRequestHeaders().getFirst("Last-Event-ID");
    lastEventIds.add(last == null ? "-" : last);
    authHeaders.add(ex.getRequestHeaders().getFirst("Authorization"));
    if (streamStatus != 200) {
      ex.sendResponseHeaders(streamStatus, -1);
      ex.close();
      return;
    }
    ex.getResponseHeaders().add("Content-Type", "text/event-stream");
    ex.sendResponseHeaders(200, 0);
    OutputStream os = ex.getResponseBody();
    try {
      for (String chunk : streamScript) {
        os.write(chunk.getBytes(StandardCharsets.UTF_8));
        os.flush();
      }
      if (holdOpen) {
        release.await(10, TimeUnit.SECONDS);
      }
      os.close();
    } catch (IOException | InterruptedException e) {
      // el cliente cortó la conexión
    }
    ex.close();
  }

  @AfterEach
  void down() {
    release.countDown();
    server.stop(0);
    pool.shutdownNow();
  }

  private static void reply(HttpExchange ex, int status, String body) throws IOException {
    byte[] b = body.getBytes(StandardCharsets.UTF_8);
    ex.getResponseHeaders().add("Content-Type", "application/json");
    ex.sendResponseHeaders(status, b.length);
    ex.getResponseBody().write(b);
    ex.close();
  }

  private URI url(String p) {
    return URI.create("http://127.0.0.1:" + server.getAddress().getPort() + p);
  }

  private RevocationFeed.Builder feed() {
    return RevocationFeed.builder(url("/v1/credentials/revocations"), () -> "Bearer rs")
        .streamUrl(url("/v1/credentials/revocations/stream"))
        .target(sink)
        .pollIntervalMillis(50)
        .backoff(20, 100);
  }

  private static void eventually(java.util.function.BooleanSupplier c) throws InterruptedException {
    long end = System.nanoTime() + TimeUnit.SECONDS.toNanos(10);
    while (!c.getAsBoolean() && System.nanoTime() < end) {
      Thread.sleep(10);
    }
    assertThat(c.getAsBoolean()).isTrue();
  }

  private static String ev(long seq, String client, String kid) {
    return "id: "
        + seq
        + "\nevent: revocation\ndata: {\"seq\":"
        + seq
        + ",\"type\":\"revoked\",\"tenantId\":\"t\",\"clientId\":\""
        + client
        + "\",\"kid\":"
        + (kid == null ? "null" : "\"" + kid + "\"")
        + ",\"reason\":\"x\",\"at\":\"2026-01-01T00:00:00Z\"}\n\n";
  }

  @Test
  void elPushInvalidaPorClientIdYKidIgnoraLatidosYAvanzaLaPosicion() throws Exception {
    streamScript = new String[] {": latido\n\n", ev(1, "svc-a", "K1"), ev(2, "svc-b", null)};
    holdOpen = true;
    try (RevocationFeed f = feed().build()) {
      f.start();
      eventually(() -> tags.containsAll(Arrays.asList("svc-a", "K1", "svc-b")));
      assertThat(f.position()).isEqualTo(2);
      assertThat(f.isStreaming()).isTrue();
      assertThat(authHeaders.get(0)).isEqualTo("Bearer rs");
    }
  }

  @Test
  void reconectaConLastEventIdTrasUnCorte() throws Exception {
    streamScript = new String[] {ev(5, "svc-a", null)};
    holdOpen = false; // el servidor cierra el stream: el cliente debe reconectar
    try (RevocationFeed f = feed().build()) {
      f.start();
      eventually(() -> streams.get() >= 3);
      assertThat(f.position()).isEqualTo(5);
      assertThat(lastEventIds.get(0)).isEqualTo("-");
      assertThat(lastEventIds.get(1)).isEqualTo("5");
    }
  }

  @Test
  void elEventoReconnectPideReconectar() throws Exception {
    streamScript = new String[] {"event: reconnect\ndata: {}\n\n"};
    holdOpen = true;
    try (RevocationFeed f = feed().build()) {
      f.start();
      eventually(() -> streams.get() >= 2);
    }
  }

  @Test
  void conElStreamCaidoElPollingDeRespaldoAplicaLosEventosYReportaElError() throws Exception {
    streamStatus = 401; // falla de configuración del RS: se informa y se sigue reintentando
    pollBody =
        "{\"events\":[{\"seq\":7,\"type\":\"revoked\",\"tenantId\":\"t\",\"clientId\":\"svc-p\","
            + "\"kid\":\"KP\",\"reason\":\"x\",\"at\":\"2026\"}],\"nextSince\":7}";
    List<Throwable> errors = Collections.synchronizedList(new ArrayList<Throwable>());
    try (RevocationFeed f = feed().onError(errors::add).build()) {
      f.start();
      eventually(() -> tags.contains("svc-p") && tags.contains("KP"));
      eventually(() -> streams.get() >= 2 && !errors.isEmpty());
      assertThat(f.position()).isEqualTo(7);
      assertThat(f.isStreaming()).isFalse();
    }
  }

  @Test
  void alConectarElStreamHacePasadaDePollingYSuspendeElSondeo() throws Exception {
    streamScript = new String[] {};
    holdOpen = true;
    try (RevocationFeed f = feed().build()) {
      f.start();
      eventually(f::isStreaming);
      eventually(() -> polls.get() >= 1);
      Thread.sleep(150); // deja pasar un posible sondeo en vuelo
      int after = polls.get();
      Thread.sleep(300);
      assertThat(polls.get()).isEqualTo(after); // sin sondeo con el stream arriba
    }
  }

  @Test
  void soloPollingSinStreamUrl() throws Exception {
    pollBody = "{\"events\":[{\"seq\":3,\"clientId\":\"svc-z\",\"kid\":null}],\"nextSince\":3}";
    try (RevocationFeed f =
        RevocationFeed.builder(url("/v1/credentials/revocations"), () -> "Bearer rs")
            .target(sink)
            .pollIntervalMillis(30)
            .build()) {
      f.start();
      eventually(() -> tags.contains("svc-z"));
      assertThat(streams.get()).isZero();
    }
  }

  @Test
  void elBackoffEsExponencialAcotadoConJitterDeVeintePorCiento() {
    RevocationFeed neutral =
        RevocationFeed.builder(url("/v1/credentials/revocations"), () -> "x")
            .backoff(1000, 30000)
            .random(
                new Random() {
                  private static final long serialVersionUID = 1L;

                  @Override
                  public double nextDouble() {
                    return 0.5; // jitter neutro
                  }
                })
            .build();
    assertThat(neutral.delayMillis(0)).isEqualTo(1000);
    assertThat(neutral.delayMillis(3)).isEqualTo(8000);
    assertThat(neutral.delayMillis(10)).isEqualTo(30000);
    RevocationFeed real =
        RevocationFeed.builder(url("/v1/credentials/revocations"), () -> "x")
            .backoff(1000, 30000)
            .build();
    for (int i = 0; i < 200; i++) {
      assertThat(real.delayMillis(2)).isBetween(3200L, 4800L);
    }
  }

  @Test
  void stopDejaSinHilosYEsIdempotente() throws Exception {
    streamScript = new String[] {};
    holdOpen = true;
    RevocationFeed f = feed().build();
    f.start();
    eventually(f::isStreaming);
    f.stop();
    f.stop();
    assertThat(f.isStreaming()).isFalse();
    boolean alive = false;
    for (Thread t : Thread.getAllStackTraces().keySet()) {
      if (t.getName().startsWith("guardian-revocation") && t.isAlive()) {
        alive = true;
      }
    }
    assertThat(alive).isFalse();
  }

  @Test
  void unEventoMalFormadoSeIgnora() throws Exception {
    streamScript = new String[] {"event: revocation\ndata: {no json\n\n", ev(9, "svc-ok", null)};
    holdOpen = true;
    try (RevocationFeed f = feed().build()) {
      f.start();
      eventually(() -> tags.contains("svc-ok"));
    }
  }
}
