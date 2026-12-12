package io.github.josepanz.guardian.core.gkb;

import io.github.josepanz.guardian.core.GuardianException;

/** Política de exportación de una clave. */
public enum Exportability {
  /** Nunca se exporta. */
  NONE("none"),
  /** Solo a destinos de confianza. */
  TRUSTED("trusted"),
  /** Exportable. */
  ANY("any");

  private final String wire;

  Exportability(String wire) {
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
   * @return política
   * @throws GuardianException {@code INVALID_EXPORTABILITY}
   */
  public static Exportability parse(String text) {
    for (Exportability e : values()) {
      if (e.wire.equals(text)) {
        return e;
      }
    }
    throw new GuardianException("INVALID_EXPORTABILITY");
  }
}
