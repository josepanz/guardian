package io.github.josepanz.guardian.spring.boot2.app;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.josepanz.guardian.core.emailrules.EmailNotAllowedException;
import io.github.josepanz.guardian.core.emailrules.EmailRulesClient;
import io.github.josepanz.guardian.core.emailrules.EmailRulesMode;
import io.github.josepanz.guardian.spring.boot2.GuardianEmailRulesAutoConfiguration;
import io.github.josepanz.guardian.spring.boot2.testing.StubServer;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;

/** Bean opcional de reglas de email por propiedades {@code guardian.email-rules.*}. */
class GuardianEmailRulesStarterTest {

  private StubServer server;
  private final AtomicReference<String> reply =
      new AtomicReference<String>("{\"decision\":\"deny\",\"reason\":\"default\",\"version\":3}");
  private final ApplicationContextRunner runner =
      new ApplicationContextRunner()
          .withConfiguration(AutoConfigurations.of(GuardianEmailRulesAutoConfiguration.class));

  @BeforeEach
  void setUp() {
    server =
        new StubServer()
            .on("/v1/email-rules/evaluate", r -> new StubServer.Reply(200, reply.get()));
    server.start();
  }

  @AfterEach
  void tearDown() {
    server.close();
  }

  private ApplicationContextRunner configured(String... extra) {
    String[] base = {
      "guardian.email-rules.base-url=" + server.url(""),
      "guardian.email-rules.client-id=sistema-a",
      "guardian.email-rules.client-secret=s3cret"
    };
    String[] all = new String[base.length + extra.length];
    System.arraycopy(base, 0, all, 0, base.length);
    System.arraycopy(extra, 0, all, base.length, extra.length);
    return runner.withPropertyValues(all);
  }

  @Test
  void sinBaseUrlNoHayBean() {
    runner.run(ctx -> assertThat(ctx).doesNotHaveBean(EmailRulesClient.class));
  }

  @Test
  void conPropiedadesEvaluaContraElServicioYBloqueaElDeny() {
    configured()
        .run(
            ctx -> {
              EmailRulesClient c = ctx.getBean(EmailRulesClient.class);
              assertThat(c.mode()).isEqualTo(EmailRulesMode.ENFORCE);
              org.junit.jupiter.api.Assertions.assertThrows(
                  EmailNotAllowedException.class, () -> c.assertAllowed("alta", "x@example.org"));
              assertThat(server.last().headers.get("authorization")).startsWith("Basic ");
              assertThat(server.last().body).contains("\"ruleset\":\"alta\"");
            });
  }

  @Test
  void modoShadowNuncaBloquea() {
    configured("guardian.email-rules.mode=shadow")
        .run(
            ctx -> {
              EmailRulesClient c = ctx.getBean(EmailRulesClient.class);
              assertThat(c.assertAllowed("alta", "x@example.org").allowed()).isTrue();
            });
  }

  @Test
  void elModoGlobalSeHeredaYElPropioGana() {
    configured("guardian.mode=shadow")
        .run(
            ctx ->
                assertThat(ctx.getBean(EmailRulesClient.class).mode())
                    .isEqualTo(EmailRulesMode.SHADOW));
    configured("guardian.mode=shadow", "guardian.email-rules.mode=enforce")
        .run(
            ctx ->
                assertThat(ctx.getBean(EmailRulesClient.class).mode())
                    .isEqualTo(EmailRulesMode.ENFORCE));
    configured("guardian.mode=off")
        .run(
            ctx ->
                assertThat(ctx.getBean(EmailRulesClient.class).mode())
                    .isEqualTo(EmailRulesMode.OFF));
    configured("guardian.mode=quizas").run(ctx -> assertThat(ctx).hasFailed());
  }

  @Test
  void failModeOpenPermiteSiElServicioNoResponde() {
    server.close();
    configured("guardian.email-rules.fail-mode=open", "guardian.email-rules.timeout-ms=300")
        .run(
            ctx ->
                assertThat(
                        ctx.getBean(EmailRulesClient.class)
                            .evaluate("alta", "a@example.com")
                            .allowed())
                    .isTrue());
    server =
        new StubServer()
            .on("/v1/email-rules/evaluate", r -> new StubServer.Reply(200, reply.get()));
    server.start();
  }

  @Test
  void sinCredencialesOConValoresInvalidosElArranqueFalla() {
    runner
        .withPropertyValues("guardian.email-rules.base-url=https://auth.example.com")
        .run(ctx -> assertThat(ctx).hasFailed());
    configured("guardian.email-rules.mode=quizas").run(ctx -> assertThat(ctx).hasFailed());
    configured("guardian.email-rules.fail-mode=quizas").run(ctx -> assertThat(ctx).hasFailed());
  }
}
