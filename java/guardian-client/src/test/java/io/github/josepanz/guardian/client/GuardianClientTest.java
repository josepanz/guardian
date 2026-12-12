package io.github.josepanz.guardian.client;

import static org.junit.jupiter.api.Assertions.assertEquals;

import org.junit.jupiter.api.Test;

class GuardianClientTest {

  @Test
  void exponeNombreDeModulo() {
    assertEquals("guardian-client", GuardianClient.MODULE);
  }
}
