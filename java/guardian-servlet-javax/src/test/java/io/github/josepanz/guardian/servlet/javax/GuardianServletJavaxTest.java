package io.github.josepanz.guardian.servlet.javax;

import static org.junit.jupiter.api.Assertions.assertEquals;

import org.junit.jupiter.api.Test;

class GuardianServletJavaxTest {

  @Test
  void exponeNombreDeModulo() {
    assertEquals("guardian-servlet-javax", GuardianServletJavax.MODULE);
  }
}
