package io.github.josepanz.guardian.core.gkb;

import io.github.josepanz.guardian.core.GuardianException;

/** Operaciones sujetas a enforcement. Cada una corresponde a un único {@link KeyUsage}. */
public enum KeyOperation {
  /** Firmar. */
  SIGN("sign", KeyUsage.SIGN, true),
  /** Verificar una firma. */
  VERIFY("verify", KeyUsage.VERIFY, false),
  /** Cifrar. */
  ENCRYPT("encrypt", KeyUsage.ENCRYPT, true),
  /** Descifrar. */
  DECRYPT("decrypt", KeyUsage.DECRYPT, false),
  /** Envolver otra clave. */
  WRAP("wrap", KeyUsage.WRAP, true),
  /** Desenvolver otra clave. */
  UNWRAP("unwrap", KeyUsage.UNWRAP, false),
  /** Derivar claves. */
  DERIVE("derive", KeyUsage.DERIVE, true),
  /** Generar un MAC. */
  MAC_GENERATE("mac-generate", KeyUsage.MAC, true),
  /** Verificar un MAC. */
  MAC_VERIFY("mac-verify", KeyUsage.MAC, false),
  /** Exportar la clave fuera del sistema. */
  EXPORT("export", null, false);

  private final String wire;
  private final KeyUsage usage;
  private final boolean generating;

  KeyOperation(String wire, KeyUsage usage, boolean generating) {
    this.wire = wire;
    this.usage = usage;
    this.generating = generating;
  }

  /**
   * Nombre en la spec.
   *
   * @return nombre textual
   */
  public String wire() {
    return wire;
  }

  KeyUsage usage() {
    return usage;
  }

  boolean isGenerating() {
    return generating;
  }

  /**
   * Parsea el nombre.
   *
   * @param text nombre de la spec
   * @return operación
   * @throws GuardianException {@code INVALID_OPERATION}
   */
  public static KeyOperation parse(String text) {
    for (KeyOperation o : values()) {
      if (o.wire.equals(text)) {
        return o;
      }
    }
    throw new GuardianException("INVALID_OPERATION");
  }
}
