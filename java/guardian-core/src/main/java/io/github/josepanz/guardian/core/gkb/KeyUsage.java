package io.github.josepanz.guardian.core.gkb;

import io.github.josepanz.guardian.core.GuardianException;

/** Uso permitido de una clave en GKB-1 (lista cerrada). */
public enum KeyUsage {
  /** Firmar. */
  SIGN("sign", true, false),
  /** Verificar firmas. */
  VERIFY("verify", false, true),
  /** Cifrar. */
  ENCRYPT("encrypt", true, false),
  /** Descifrar. */
  DECRYPT("decrypt", false, true),
  /** Envolver claves. */
  WRAP("wrap", true, false),
  /** Desenvolver claves. */
  UNWRAP("unwrap", false, true),
  /** Derivar claves. */
  DERIVE("derive", true, false),
  /** MAC (generar y verificar; el modo distingue la dirección). */
  MAC("mac", false, false);

  private final String wire;
  private final boolean generator;
  private final boolean verifier;

  KeyUsage(String wire, boolean generator, boolean verifier) {
    this.wire = wire;
    this.generator = generator;
    this.verifier = verifier;
  }

  /**
   * Nombre en la spec.
   *
   * @return nombre textual
   */
  public String wire() {
    return wire;
  }

  boolean isGenerator() {
    return generator;
  }

  boolean isVerifier() {
    return verifier;
  }

  /**
   * Parsea el nombre.
   *
   * @param text nombre de la spec
   * @return uso
   * @throws GuardianException {@code INVALID_USAGE}
   */
  public static KeyUsage parse(String text) {
    for (KeyUsage u : values()) {
      if (u.wire.equals(text)) {
        return u;
      }
    }
    throw new GuardianException("INVALID_USAGE");
  }
}
