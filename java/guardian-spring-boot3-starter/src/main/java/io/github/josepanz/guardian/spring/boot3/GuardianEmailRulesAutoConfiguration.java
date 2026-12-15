package io.github.josepanz.guardian.spring.boot3;

import io.github.josepanz.guardian.core.emailrules.EmailRulesClient;
import io.github.josepanz.guardian.core.emailrules.EmailRulesFailMode;
import io.github.josepanz.guardian.core.emailrules.EmailRulesMode;
import io.github.josepanz.guardian.core.http.UrlConnectionTransport;
import java.net.URI;
import java.time.Clock;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/**
 * Cliente de reglas de email, opcional y independiente del pipeline de credenciales: se crea solo
 * si está {@code guardian.email-rules.base-url} (también sirve a un servicio que no verifica
 * credenciales con guardian). Fallo cerrado: sin {@code client-id} y {@code client-secret} el
 * arranque falla, y un {@code mode} o {@code fail-mode} inválido también.
 */
@Configuration(proxyBeanMethods = false)
@EnableConfigurationProperties(GuardianProperties.class)
public class GuardianEmailRulesAutoConfiguration {

  @Bean
  @ConditionalOnProperty(prefix = "guardian.email-rules", name = "base-url")
  @ConditionalOnMissingBean
  public EmailRulesClient guardianEmailRulesClient(GuardianProperties p) {
    GuardianProperties.EmailRules e = p.getEmailRules();
    String base = e.getBaseUrl().endsWith("/") ? e.getBaseUrl() : e.getBaseUrl() + "/";
    int timeout = (int) Math.min(Math.max(e.getTimeoutMs(), 1L), 60_000L);
    return EmailRulesClient.builder(
            new UrlConnectionTransport(timeout, timeout, 64 * 1024, p.isAllowInsecureHttp()),
            URI.create(base + "v1/email-rules/evaluate"),
            GuardianAutoConfiguration.basicHeader(e.getClientId(), e.getClientSecret()))
        .mode(emailMode(p))
        .failMode(
            parse(EmailRulesFailMode.class, e.getFailMode(), "guardian.email-rules.fail-mode"))
        .allowTtlSeconds(e.getAllowTtlSeconds())
        .denyTtlSeconds(e.getDenyTtlSeconds())
        .staleSeconds(e.getStaleSeconds())
        .maxEntries(e.getMaxEntries())
        .timeoutMillis(timeout)
        .clock(Clock.systemUTC())
        .build();
  }

  /** Modo propio si está fijado; si no, el global ({@code guardian.mode}). */
  private static EmailRulesMode emailMode(GuardianProperties p) {
    String own = p.getEmailRules().getMode();
    if (own == null || own.trim().isEmpty()) {
      return EmailRulesMode.valueOf(p.resolveMode().name());
    }
    return parse(EmailRulesMode.class, own, "guardian.email-rules.mode");
  }

  private static <T extends Enum<T>> T parse(Class<T> type, String value, String property) {
    try {
      return Enum.valueOf(type, value.trim().toUpperCase(java.util.Locale.ROOT));
    } catch (IllegalArgumentException | NullPointerException ex) {
      throw new IllegalStateException(property + " tiene un valor inválido");
    }
  }
}
