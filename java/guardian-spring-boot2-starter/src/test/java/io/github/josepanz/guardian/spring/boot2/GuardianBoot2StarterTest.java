package io.github.josepanz.guardian.spring.boot2;

import static org.junit.jupiter.api.Assertions.assertEquals;

import org.junit.jupiter.api.Test;

class GuardianBoot2StarterTest {

  @Test
  void exponeNombreDeModulo() {
    assertEquals("guardian-spring-boot2-starter", GuardianBoot2Starter.MODULE);
  }
}
