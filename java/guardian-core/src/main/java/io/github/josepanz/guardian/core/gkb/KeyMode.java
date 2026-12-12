package io.github.josepanz.guardian.core.gkb;

import io.github.josepanz.guardian.core.GuardianException;

/** Dirección permitida de una clave: generar, verificar o ambas. */
public enum KeyMode {
  /** Genera y verifica. */
  BOTH("both"),
  /** Solo genera (firma, cifra, envuelve, deriva, MAC). */
  GENERATE_ONLY("generate-only"),
  /** Solo verifica (verifica, descifra, desenvuelve, MAC). */
  VERIFY_ONLY("verify-only");

  private final String wire;

  KeyMode(String wire) {
    this.wire = wire;
  }

  /**
   * Nombre en la spec.
   *
   * @return nombre textual
   */
  public String wire() {
    return wire;
  }

  /**
   * Parsea el nombre.
   *
   * @param text nombre de la spec
   * @return modo
   * @throws GuardianException {@code INVALID_MODE}
   */
  public static KeyMode parse(String text) {
    for (KeyMode m : values()) {
      if (m.wire.equals(text)) {
        return m;
      }
    }
    throw new GuardianException("INVALID_MODE");
  }
}
