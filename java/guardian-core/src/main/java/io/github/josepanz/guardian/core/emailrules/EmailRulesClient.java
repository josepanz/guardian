package io.github.josepanz.guardian.core.emailrules;

import io.github.josepanz.guardian.core.GuardianException;
import io.github.josepanz.guardian.core.http.HttpReply;
import io.github.josepanz.guardian.core.http.HttpTransport;
import io.github.josepanz.guardian.core.json.Json;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.Callable;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.function.Consumer;
import java.util.function.Supplier;
import java.util.logging.Logger;
import java.util.regex.Pattern;

/**
 * Cliente de las reglas de email de guardian ({@code POST /v1/email-rules/evaluate}). Patrón:
 * facade con política de resiliencia — modo ({@link EmailRulesMode}), fail mode ({@link
 * EmailRulesFailMode}), caché LRU con TTL distinto para allow (300 s) y deny (60 s),
 * stale-if-error, single-flight por (ruleset, email) y timeout. El API Client necesita el scope
 * {@code email-rules:evaluate}.
 *
 * <p>Seguridad: {@link #assertAllowed} falla con un error genérico ({@link
 * EmailNotAllowedException}, 422) que no revela regla ni motivo; el email NUNCA se escribe en los
 * logs. En {@code SHADOW} se evalúa y se registra, pero nada se bloquea. Es seguro entre hilos.
 */
public final class EmailRulesClient {

  private static final Logger LOG = Logger.getLogger(EmailRulesClient.class.getName());
  private static final Pattern RULESET = Pattern.compile("^[a-z0-9]+(-[a-z0-9]+)*$");

  private static final class Remote {
    final boolean allow;
    final String reason;
    final String ruleId;
    final int version;
    final int cacheTtl;
    final String matchedBy;
    final String canonicalEmail;

    Remote(
        boolean allow,
        String reason,
        String ruleId,
        int version,
        int cacheTtl,
        String matchedBy,
        String canonicalEmail) {
      this.allow = allow;
      this.reason = reason;
      this.ruleId = ruleId;
      this.version = version;
      this.cacheTtl = cacheTtl;
      this.matchedBy = matchedBy;
      this.canonicalEmail = canonicalEmail;
    }
  }

  private static final class Entry {
    final Remote value;
    final long freshUntil;
    final long staleUntil;

    Entry(Remote value, long freshUntil, long staleUntil) {
      this.value = value;
      this.freshUntil = freshUntil;
      this.staleUntil = staleUntil;
    }
  }

  /** Configuración del cliente. */
  public static final class Builder {
    private final HttpTransport transport;
    private final URI evaluateUrl;
    private final Supplier<String> authorization;
    private EmailRulesMode mode = EmailRulesMode.ENFORCE;
    private EmailRulesFailMode failMode = EmailRulesFailMode.CLOSED;
    private long allowTtlSeconds = 300;
    private long denyTtlSeconds = 60;
    private long staleSeconds = 3600;
    private int maxEntries = 10_000;
    private long timeoutMillis = 2000;
    private Clock clock = Clock.systemUTC();
    private Consumer<String> log;

    Builder(HttpTransport transport, URI evaluateUrl, Supplier<String> authorization) {
      if (transport == null || evaluateUrl == null || authorization == null) {
        throw new GuardianException(
            "INVALID_PARAMS", "transport, evaluateUrl y authorization son obligatorios");
      }
      this.transport = transport;
      this.evaluateUrl = evaluateUrl;
      this.authorization = authorization;
    }

    /**
     * Modo (default {@code ENFORCE}).
     *
     * @param value modo
     * @return este builder
     */
    public Builder mode(EmailRulesMode value) {
      this.mode = value;
      return this;
    }

    /**
     * Fail mode (default {@code CLOSED}).
     *
     * @param value fail mode
     * @return este builder
     */
    public Builder failMode(EmailRulesFailMode value) {
      this.failMode = value;
      return this;
    }

    /**
     * TTL máximo de un allow en caché (default 300).
     *
     * @param seconds segundos
     * @return este builder
     */
    public Builder allowTtlSeconds(long seconds) {
      this.allowTtlSeconds = seconds;
      return this;
    }

    /**
     * TTL máximo de un deny en caché (default 60).
     *
     * @param seconds segundos
     * @return este builder
     */
    public Builder denyTtlSeconds(long seconds) {
      this.denyTtlSeconds = seconds;
      return this;
    }

    /**
     * Cuánto después de vencer se puede servir una entrada si el servicio falla (default 3600; 0 =
     * nunca).
     *
     * @param seconds segundos
     * @return este builder
     */
    public Builder staleSeconds(long seconds) {
      this.staleSeconds = seconds;
      return this;
    }

    /**
     * Tope de entradas de la caché (default 10000).
     *
     * @param value entradas
     * @return este builder
     */
    public Builder maxEntries(int value) {
      this.maxEntries = value;
      return this;
    }

    /**
     * Timeout total de cada consulta (default 2000 ms).
     *
     * @param millis milisegundos
     * @return este builder
     */
    public Builder timeoutMillis(long millis) {
      this.timeoutMillis = millis;
      return this;
    }

    /**
     * Reloj (pruebas).
     *
     * @param value reloj
     * @return este builder
     */
    public Builder clock(Clock value) {
      this.clock = value;
      return this;
    }

    /**
     * Destino de los eventos de observabilidad (shadow, errores, stale); sin él se usa {@code
     * java.util.logging}. Nunca recibe el email.
     *
     * @param sink consumidor de líneas de log
     * @return este builder
     */
    public Builder logSink(Consumer<String> sink) {
      this.log = sink;
      return this;
    }

    /**
     * Construye el cliente.
     *
     * @return cliente
     * @throws GuardianException {@code INVALID_PARAMS} si algún valor es inválido
     */
    public EmailRulesClient build() {
      if (allowTtlSeconds < 0
          || denyTtlSeconds < 0
          || staleSeconds < 0
          || maxEntries < 1
          || timeoutMillis <= 0
          || mode == null
          || failMode == null) {
        throw new GuardianException("INVALID_PARAMS", "parámetros de email-rules inválidos");
      }
      return new EmailRulesClient(this);
    }
  }

  /**
   * Inicia la configuración.
   *
   * @param transport transporte HTTP (https; sin redirecciones)
   * @param evaluateUrl URL de {@code /v1/email-rules/evaluate}
   * @param authorization valor del header {@code Authorization} del API Client
   * @return builder
   */
  public static Builder builder(
      HttpTransport transport, URI evaluateUrl, Supplier<String> authorization) {
    return new Builder(transport, evaluateUrl, authorization);
  }

  private static final ExecutorService POOL =
      Executors.newCachedThreadPool(
          new ThreadFactory() {
            @Override
            public Thread newThread(Runnable r) {
              Thread t = new Thread(r, "guardian-email-rules");
              t.setDaemon(true);
              return t;
            }
          });

  private final HttpTransport transport;
  private final URI evaluateUrl;
  private final Supplier<String> authorization;
  private final EmailRulesMode mode;
  private final EmailRulesFailMode failMode;
  private final long allowTtl;
  private final long denyTtl;
  private final long staleTtl;
  private final long timeoutMillis;
  private final Clock clock;
  private final Consumer<String> log;
  private final Map<String, Entry> cache;
  private final Map<String, Integer> versions = new ConcurrentHashMap<String, Integer>();
  private final ConcurrentHashMap<String, CompletableFuture<Remote>> inflight =
      new ConcurrentHashMap<String, CompletableFuture<Remote>>();

  private EmailRulesClient(Builder b) {
    this.transport = b.transport;
    this.evaluateUrl = b.evaluateUrl;
    this.authorization = b.authorization;
    this.mode = b.mode;
    this.failMode = b.failMode;
    this.allowTtl = b.allowTtlSeconds;
    this.denyTtl = b.denyTtlSeconds;
    this.staleTtl = b.staleSeconds;
    this.timeoutMillis = b.timeoutMillis;
    this.clock = b.clock;
    this.log =
        b.log != null
            ? b.log
            : new Consumer<String>() {
              @Override
              public void accept(String line) {
                LOG.info(line);
              }
            };
    final int max = b.maxEntries;
    this.cache =
        new LinkedHashMap<String, Entry>(16, 0.75f, true) {
          private static final long serialVersionUID = 1L;

          @Override
          protected boolean removeEldestEntry(Map.Entry<String, Entry> eldest) {
            return size() > max;
          }
        };
  }

  /**
   * Modo configurado.
   *
   * @return modo
   */
  public EmailRulesMode mode() {
    return mode;
  }

  /**
   * Evalúa {@code email} contra el ruleset. No lanza por una falla del servicio: aplica el fail
   * mode (salvo {@code SHADOW}, que nunca bloquea).
   *
   * @param ruleset código del ruleset del tenant (p. ej. {@code alta-usuarios})
   * @param email dirección a evaluar
   * @return decisión
   * @throws GuardianException {@code INVALID_PARAMS} si el código de ruleset es inválido
   */
  public EmailRulesDecision evaluate(String ruleset, String email) {
    if (ruleset == null || ruleset.length() > 64 || !RULESET.matcher(ruleset).matches()) {
      throw new GuardianException("INVALID_PARAMS", "código de ruleset inválido");
    }
    if (mode == EmailRulesMode.OFF) {
      return new EmailRulesDecision(true, "off", null, 0, EmailRulesDecision.Source.OFF, true);
    }
    String text = email == null ? "" : email.trim();
    String key = ruleset + '\u0000' + text;
    Entry hit = lookup(key);
    long now = clock.millis();
    if (hit != null && now < hit.freshUntil) {
      return finish(ruleset, hit.value, EmailRulesDecision.Source.CACHE);
    }
    try {
      Remote remote = single(key, ruleset, text);
      return finish(ruleset, remote, EmailRulesDecision.Source.REMOTE);
    } catch (RuntimeException e) {
      String code =
          e instanceof GuardianException ? ((GuardianException) e).getCode() : "UNAVAILABLE";
      if (hit != null && clock.millis() < hit.staleUntil) {
        log.accept("email-rules stale ruleset=" + ruleset + " error=" + code);
        return finish(ruleset, hit.value, EmailRulesDecision.Source.STALE);
      }
      log.accept("email-rules error ruleset=" + ruleset + " error=" + code);
      boolean open = failMode == EmailRulesFailMode.OPEN;
      return new EmailRulesDecision(
          open,
          "unavailable",
          null,
          0,
          EmailRulesDecision.Source.FAIL_MODE,
          mode == EmailRulesMode.SHADOW || open);
    }
  }

  /**
   * Evalúa y lanza si la aplicación no debe aceptar el email.
   *
   * @param ruleset código del ruleset
   * @param email dirección
   * @return la decisión (cuando se permite)
   * @throws EmailNotAllowedException 422 genérico, sin regla ni motivo
   */
  public EmailRulesDecision assertAllowed(String ruleset, String email) {
    EmailRulesDecision d = evaluate(ruleset, email);
    if (!d.allowed()) {
      throw new EmailNotAllowedException();
    }
    return d;
  }

  /** Descarta la caché. */
  public void clear() {
    synchronized (cache) {
      cache.clear();
    }
    versions.clear();
  }

  private Entry lookup(String key) {
    synchronized (cache) {
      return cache.get(key);
    }
  }

  private EmailRulesDecision finish(String ruleset, Remote v, EmailRulesDecision.Source source) {
    boolean allowed = mode == EmailRulesMode.SHADOW || v.allow;
    if (mode == EmailRulesMode.SHADOW) {
      log.accept(
          "email-rules shadow ruleset="
              + ruleset
              + " decision="
              + (v.allow ? "allow" : "deny")
              + " reason="
              + v.reason
              + (v.matchedBy == null ? "" : " matchedBy=" + v.matchedBy)
              + " source="
              + source);
    }
    return new EmailRulesDecision(
        v.allow, v.reason, v.ruleId, v.version, source, allowed, v.matchedBy, v.canonicalEmail);
  }

  /** Single-flight: consultas simultáneas por el mismo (ruleset, email) comparten una llamada. */
  private Remote single(String key, String ruleset, String email) {
    CompletableFuture<Remote> mine = new CompletableFuture<Remote>();
    CompletableFuture<Remote> running = inflight.putIfAbsent(key, mine);
    if (running != null) {
      try {
        return running.get(timeoutMillis, TimeUnit.MILLISECONDS);
      } catch (InterruptedException e) {
        Thread.currentThread().interrupt();
        throw new GuardianException("EMAIL_RULES_UNAVAILABLE", "interrumpido");
      } catch (ExecutionException | TimeoutException e) {
        throw new GuardianException("EMAIL_RULES_UNAVAILABLE", "consulta compartida fallida");
      }
    }
    try {
      Remote r = fetch(ruleset, email);
      store(key, ruleset, r);
      mine.complete(r);
      return r;
    } catch (RuntimeException e) {
      mine.completeExceptionally(e);
      throw e;
    } finally {
      inflight.remove(key);
    }
  }

  private Remote fetch(final String ruleset, final String email) {
    Future<Remote> f =
        POOL.submit(
            new Callable<Remote>() {
              @Override
              public Remote call() {
                return post(ruleset, email);
              }
            });
    try {
      return f.get(timeoutMillis, TimeUnit.MILLISECONDS);
    } catch (TimeoutException e) {
      f.cancel(true);
      throw new GuardianException("EMAIL_RULES_TIMEOUT");
    } catch (InterruptedException e) {
      f.cancel(true);
      Thread.currentThread().interrupt();
      throw new GuardianException("EMAIL_RULES_UNAVAILABLE", "interrumpido");
    } catch (ExecutionException e) {
      Throwable c = e.getCause();
      if (c instanceof GuardianException) {
        throw (GuardianException) c;
      }
      throw new GuardianException("EMAIL_RULES_UNAVAILABLE", "falla de transporte");
    }
  }

  private Remote post(String ruleset, String email) {
    Map<String, String> headers = new LinkedHashMap<String, String>();
    headers.put("Authorization", authorization.get());
    headers.put("Content-Type", "application/json");
    headers.put("Accept", "application/json");
    String body = "{\"ruleset\":" + Json.quote(ruleset) + ",\"email\":" + Json.quote(email) + "}";
    HttpReply r =
        transport.execute("POST", evaluateUrl, headers, body.getBytes(StandardCharsets.UTF_8));
    if (r.status() != 200) {
      throw new GuardianException("EMAIL_RULES_HTTP_" + r.status());
    }
    Map<String, Object> json;
    try {
      json = Json.parseObject(new String(r.body(), StandardCharsets.UTF_8));
    } catch (GuardianException e) {
      throw new GuardianException("EMAIL_RULES_BAD_RESPONSE");
    }
    Object decision = json.get("decision");
    Object reason = json.get("reason");
    Object version = json.get("version");
    boolean ok =
        ("allow".equals(decision) || "deny".equals(decision))
            && reason instanceof String
            && isReason((String) reason)
            && version instanceof Long
            && ((Long) version) >= 0
            && ((Long) version) <= Integer.MAX_VALUE;
    if (!ok) {
      throw new GuardianException("EMAIL_RULES_BAD_RESPONSE");
    }
    Object ruleId = json.get("ruleId");
    Object ttl = json.get("cacheTtl");
    Object matchedBy = json.get("matchedBy");
    Object canonical = json.get("canonicalEmail");
    return new Remote(
        "allow".equals(decision),
        (String) reason,
        ruleId instanceof String ? (String) ruleId : null,
        ((Long) version).intValue(),
        ttl instanceof Long && ((Long) ttl) > 0 ? (int) Math.min((Long) ttl, 86_400L) : -1,
        matchedBy instanceof String && isMatchedBy((String) matchedBy) ? (String) matchedBy : null,
        canonical instanceof String ? (String) canonical : null);
  }

  private static boolean isReason(String r) {
    return "rule".equals(r)
        || "default".equals(r)
        || "malformed".equals(r)
        || "ruleset-suspended".equals(r)
        || "alias-not-allowed".equals(r);
  }

  private static boolean isMatchedBy(String m) {
    return "alias-policy".equals(m)
        || "rule".equals(m)
        || "default".equals(m)
        || "malformed".equals(m)
        || "ruleset-suspended".equals(m);
  }

  private void store(String key, String ruleset, Remote r) {
    Integer seen = versions.get(ruleset);
    synchronized (cache) {
      // Una versión más nueva del ruleset invalida lo cacheado con la anterior.
      if (seen != null && r.version > seen) {
        Iterator<String> it = cache.keySet().iterator();
        String prefix = ruleset + '\u0000';
        while (it.hasNext()) {
          if (it.next().startsWith(prefix)) {
            it.remove();
          }
        }
      }
      if (seen == null || r.version >= seen) {
        versions.put(ruleset, r.version);
      }
      long own = r.allow ? allowTtl : denyTtl;
      long ttl = r.cacheTtl > 0 ? Math.min(own, r.cacheTtl) : own;
      if (ttl <= 0) {
        return;
      }
      long now = clock.millis();
      cache.put(key, new Entry(r, now + ttl * 1000L, now + (ttl + staleTtl) * 1000L));
    }
  }
}
