package io.github.josepanz.guardian.core;

import static org.junit.jupiter.api.Assertions.assertEquals;

import org.junit.jupiter.api.Test;

class GuardianCoreTest {

  @Test
  void exponeNombreDeModulo() {
    assertEquals("guardian-core", GuardianCore.MODULE);
  }
}
