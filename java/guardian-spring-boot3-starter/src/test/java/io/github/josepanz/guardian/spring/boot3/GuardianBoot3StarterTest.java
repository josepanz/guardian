package io.github.josepanz.guardian.spring.boot3;

import static org.junit.jupiter.api.Assertions.assertEquals;

import org.junit.jupiter.api.Test;

class GuardianBoot3StarterTest {

  @Test
  void exponeNombreDeModulo() {
    assertEquals("guardian-spring-boot3-starter", GuardianBoot3Starter.MODULE);
  }
}
