package io.github.josepanz.guardian.servlet.jakarta;

import static org.junit.jupiter.api.Assertions.assertEquals;

import org.junit.jupiter.api.Test;

class GuardianServletJakartaTest {

  @Test
  void exponeNombreDeModulo() {
    assertEquals("guardian-servlet-jakarta", GuardianServletJakarta.MODULE);
  }
}
