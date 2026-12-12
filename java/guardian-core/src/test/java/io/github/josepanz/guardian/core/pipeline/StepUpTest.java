package io.github.josepanz.guardian.core.pipeline;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.Collections;
import org.junit.jupiter.api.Test;

class StepUpTest {

  private static Principal p(String acr, Long authTime) {
    return new Principal(
        "bearer",
        "u",
        "t",
        "c",
        Collections.<String>emptySet(),
        Collections.<String>emptySet(),
        acr,
        authTime);
  }

  @Test
  void cumpleConAcrIgualOMayorYAutenticacionReciente() {
    assertThat(
            StepUp.challengeIfInsufficient(
                p("urn:guardian:acr:3", 1000L), "urn:guardian:acr:2", 300L, 1100))
        .isNull();
    assertThat(
            StepUp.challengeIfInsufficient(
                p("urn:guardian:acr:2", null), "urn:guardian:acr:2", null, 1100))
        .isNull();
  }

  @Test
  void unAcrMenorDesconocidoOAusenteNoCumple() {
    String c =
        StepUp.challengeIfInsufficient(
            p("urn:guardian:acr:1", 1000L), "urn:guardian:acr:2", null, 1100);
    assertThat(c)
        .contains("error=\"insufficient_user_authentication\"")
        .contains("acr_values=\"urn:guardian:acr:2\"");
    assertThat(StepUp.challengeIfInsufficient(p("otro", 1L), "urn:guardian:acr:1", null, 5))
        .isNotNull();
    assertThat(StepUp.challengeIfInsufficient(p(null, 1L), "urn:guardian:acr:1", null, 5))
        .isNotNull();
  }

  @Test
  void unaAutenticacionVencidaOSinAuthTimePideMaxAge() {
    String c = StepUp.challengeIfInsufficient(p("urn:guardian:acr:2", 1000L), null, 60L, 2000);
    assertThat(c).contains("max_age=\"60\"");
    assertThat(StepUp.challengeIfInsufficient(p("urn:guardian:acr:2", null), null, 60L, 2000))
        .isNotNull();
  }
}
