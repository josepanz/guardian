package io.github.josepanz.guardian.core.emailrules;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.github.josepanz.guardian.core.GuardianException;
import io.github.josepanz.guardian.core.http.UrlConnectionTransport;
import io.github.josepanz.guardian.core.testing.MutableClock;
import io.github.josepanz.guardian.core.testing.StubServer;
import java.net.URI;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

class EmailRulesClientTest {

  private static final String ALLOW =
      "{\"decision\":\"allow\",\"reason\":\"rule\",\"ruleId\":\"r-interna\",\"version\":1}";
  private static final String DENY = "{\"decision\":\"deny\",\"reason\":\"default\",\"version\":1}";

  private StubServer server;
  private final AtomicReference<StubServer.Reply> reply = new AtomicReference<StubServer.Reply>();
  private final AtomicInteger delayMs = new AtomicInteger();
  private final MutableClock clock = new MutableClock(1_700_000_000_000L);
  private final List<String> logs = Collections.synchronizedList(new ArrayList<String>());

  @BeforeEach
  void setUp() {
    reply.set(new StubServer.Reply(200, ALLOW));
    server =
        new StubServer()
            .on(
                "/v1/email-rules/evaluate",
                r -> {
                  if (delayMs.get() > 0) {
                    try {
                      Thread.sleep(delayMs.get());
                    } catch (InterruptedException e) {
                      Thread.currentThread().interrupt();
                    }
                  }
                  return reply.get();
                })
            .start();
  }

  @AfterEach
  void tearDown() {
    server.close();
  }

  private EmailRulesClient.Builder builder() {
    return EmailRulesClient.builder(
            new UrlConnectionTransport(),
            URI.create(server.url("/v1/email-rules/evaluate")),
            () -> "Basic abc")
        .clock(clock)
        .logSink(logs::add);
  }

  private void respond(int status, String body) {
    reply.set(new StubServer.Reply(status, body));
  }

  @Test
  void enforceEnviaRulesetYEmailConLaAutenticacionYRespetaLaDecision() {
    EmailRulesClient c = builder().build();
    EmailRulesDecision d = c.evaluate("alta-usuarios", "ana@example.com");
    assertThat(d.allowed()).isTrue();
    assertThat(d.decisionIsAllow()).isTrue();
    assertThat(d.ruleId()).isEqualTo("r-interna");
    assertThat(d.version()).isEqualTo(1);
    assertThat(d.source()).isEqualTo(EmailRulesDecision.Source.REMOTE);
    assertThat(server.last().headers.get("authorization")).isEqualTo("Basic abc");
    assertThat(server.last().body)
        .isEqualTo("{\"ruleset\":\"alta-usuarios\",\"email\":\"ana@example.com\"}");
    respond(200, DENY);
    assertThat(c.evaluate("alta-usuarios", "otro@example.org").allowed()).isFalse();
  }

  @Test
  void exponeMatchedByYCanonicalEmailOpcionalesYAceptaAliasNotAllowed() {
    respond(
        200,
        "{\"decision\":\"deny\",\"reason\":\"alias-not-allowed\",\"matchedBy\":\"alias-policy\","
            + "\"canonicalEmail\":\"ana@example.com\",\"normalizedEmail\":\"ana+x@example.com\",\"version\":3}");
    EmailRulesClient c = builder().build();
    EmailRulesDecision d = c.evaluate("alta", "ana+x@example.com");
    assertThat(d.allowed()).isFalse();
    assertThat(d.reason()).isEqualTo("alias-not-allowed");
    assertThat(d.matchedBy()).isEqualTo("alias-policy");
    assertThat(d.canonicalEmail()).isEqualTo("ana@example.com");
    assertThat(d.toString()).doesNotContain("example.com");
    // un servidor anterior (sin los campos nuevos) sigue funcionando
    respond(200, ALLOW);
    EmailRulesDecision old = c.evaluate("alta", "otro@example.com");
    assertThat(old.allowed()).isTrue();
    assertThat(old.matchedBy()).isNull();
    assertThat(old.canonicalEmail()).isNull();
  }

  @Test
  void modoOffPermiteSinConsultar() {
    EmailRulesClient c = builder().mode(EmailRulesMode.OFF).build();
    assertThat(c.evaluate("alta", "a@example.com").allowed()).isTrue();
    assertThat(server.hits("/v1/email-rules/evaluate")).isZero();
  }

  @Test
  void assertAllowedLanzaUn422GenericoSinRegla() {
    respond(
        200, "{\"decision\":\"deny\",\"reason\":\"rule\",\"ruleId\":\"secreta\",\"version\":1}");
    EmailRulesClient c = builder().build();
    assertThatThrownBy(() -> c.assertAllowed("alta", "x@example.com"))
        .isInstanceOf(EmailNotAllowedException.class)
        .hasMessage("EMAIL_NOT_ALLOWED")
        .satisfies(e -> assertThat(((EmailNotAllowedException) e).status()).isEqualTo(422));
  }

  @Test
  void cacheAllow300sYDeny60sConTtlDistintos() {
    EmailRulesClient c = builder().build();
    c.evaluate("alta", "a@example.com");
    respond(200, DENY);
    c.evaluate("alta", "b@example.com");
    assertThat(server.hits("/v1/email-rules/evaluate")).isEqualTo(2);
    clock.advanceSeconds(59);
    assertThat(c.evaluate("alta", "a@example.com").source())
        .isEqualTo(EmailRulesDecision.Source.CACHE);
    assertThat(c.evaluate("alta", "b@example.com").source())
        .isEqualTo(EmailRulesDecision.Source.CACHE);
    clock.advanceSeconds(2); // 61 s: venció el deny, no el allow
    assertThat(c.evaluate("alta", "a@example.com").source())
        .isEqualTo(EmailRulesDecision.Source.CACHE);
    assertThat(c.evaluate("alta", "b@example.com").source())
        .isEqualTo(EmailRulesDecision.Source.REMOTE);
    clock.advanceSeconds(250);
    assertThat(c.evaluate("alta", "a@example.com").source())
        .isEqualTo(EmailRulesDecision.Source.REMOTE);
  }

  @Test
  void elCacheTtlDelServidorAcotaAlConfigurado() {
    respond(200, "{\"decision\":\"allow\",\"reason\":\"rule\",\"version\":1,\"cacheTtl\":10}");
    EmailRulesClient c = builder().build();
    c.evaluate("alta", "a@example.com");
    clock.advanceSeconds(11);
    assertThat(c.evaluate("alta", "a@example.com").source())
        .isEqualTo(EmailRulesDecision.Source.REMOTE);
  }

  @Test
  void staleIfErrorSirveLaEntradaVencidaSiElServicioFalla() {
    EmailRulesClient c = builder().build();
    c.evaluate("alta", "a@example.com");
    respond(503, "{}");
    clock.advanceSeconds(400);
    EmailRulesDecision d = c.evaluate("alta", "a@example.com");
    assertThat(d.source()).isEqualTo(EmailRulesDecision.Source.STALE);
    assertThat(d.allowed()).isTrue();
    clock.advanceSeconds(4000);
    assertThat(c.evaluate("alta", "a@example.com").source())
        .isEqualTo(EmailRulesDecision.Source.FAIL_MODE);
  }

  @Test
  void failModeClosedBloqueaYOpenPermite() {
    respond(500, "{}");
    EmailRulesDecision closed = builder().build().evaluate("alta", "a@example.com");
    assertThat(closed.allowed()).isFalse();
    assertThat(closed.reason()).isEqualTo("unavailable");
    EmailRulesDecision open =
        builder().failMode(EmailRulesFailMode.OPEN).build().evaluate("alta", "a@example.com");
    assertThat(open.allowed()).isTrue();
    assertThat(open.source()).isEqualTo(EmailRulesDecision.Source.FAIL_MODE);
  }

  @Test
  void timeoutCuentaComoFalla() {
    delayMs.set(600);
    EmailRulesClient c = builder().timeoutMillis(100).build();
    assertThat(c.evaluate("alta", "a@example.com").source())
        .isEqualTo(EmailRulesDecision.Source.FAIL_MODE);
  }

  @Test
  void respuestasInvalidasNoSeCachean() {
    respond(200, "{\"decision\":\"quizas\"}");
    EmailRulesClient c = builder().build();
    assertThat(c.evaluate("alta", "a@example.com").allowed()).isFalse();
    respond(200, ALLOW);
    assertThat(c.evaluate("alta", "a@example.com").allowed()).isTrue();
  }

  @Test
  void shadowNuncaBloqueaNiPorFallasYNoLogueaElEmail() {
    respond(200, DENY);
    EmailRulesClient c = builder().mode(EmailRulesMode.SHADOW).build();
    EmailRulesDecision d = c.evaluate("alta", "secreto@example.com");
    assertThat(d.decisionIsAllow()).isFalse();
    assertThat(d.allowed()).isTrue();
    respond(500, "{}");
    assertThat(c.assertAllowed("alta", "otro@example.com").allowed()).isTrue();
    assertThat(logs).isNotEmpty();
    assertThat(String.join("|", logs)).contains("shadow").doesNotContain("example.com");
  }

  @Test
  void unaVersionNuevaInvalidaLoCacheadoConLaAnterior() {
    EmailRulesClient c = builder().build();
    c.evaluate("alta", "a@example.com");
    respond(200, "{\"decision\":\"allow\",\"reason\":\"rule\",\"version\":2}");
    c.evaluate("alta", "b@example.com");
    assertThat(c.evaluate("alta", "a@example.com").source())
        .isEqualTo(EmailRulesDecision.Source.REMOTE);
  }

  @Test
  void singleFlightComparteUnaSolaLlamada() throws Exception {
    delayMs.set(300);
    final EmailRulesClient c = builder().timeoutMillis(3000).build();
    ExecutorService pool = Executors.newFixedThreadPool(5);
    try {
      List<Future<EmailRulesDecision>> all = new ArrayList<Future<EmailRulesDecision>>();
      for (int i = 0; i < 5; i++) {
        all.add(
            pool.submit(
                new Callable<EmailRulesDecision>() {
                  @Override
                  public EmailRulesDecision call() {
                    return c.evaluate("alta", "a@example.com");
                  }
                }));
      }
      for (Future<EmailRulesDecision> f : all) {
        assertThat(f.get().allowed()).isTrue();
      }
    } finally {
      pool.shutdownNow();
    }
    assertThat(server.hits("/v1/email-rules/evaluate")).isEqualTo(1);
  }

  @Test
  void rechazaRulesetInvalidoYParametrosInvalidos() {
    EmailRulesClient c = builder().build();
    assertThatThrownBy(() -> c.evaluate("Mal Code", "a@example.com"))
        .isInstanceOf(GuardianException.class)
        .extracting("code")
        .isEqualTo("INVALID_PARAMS");
    assertThatThrownBy(() -> builder().timeoutMillis(0).build())
        .isInstanceOf(GuardianException.class);
  }
}
