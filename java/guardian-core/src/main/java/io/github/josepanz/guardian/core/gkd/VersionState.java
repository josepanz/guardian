package io.github.josepanz.guardian.core.gkd;

import io.github.josepanz.guardian.core.GuardianException;

/** Estado de una versión de master key (GKD-1 §3.5). */
public enum VersionState {
  /** Emite y valida. */
  ACTIVE("active"),
  /** Solo valida. */
  VERIFY_ONLY("verify-only"),
  /** Rechazada para todo; irreversible. */
  RETIRED("retired");

  private final String wire;

  VersionState(String wire) {
    this.wire = wire;
  }

  /**
   * Nombre en el formato de la spec.
   *
   * @return {@code active}, {@code verify-only} o {@code retired}
   */
  public String wire() {
    return wire;
  }

  /**
   * Parsea un estado.
   *
   * @param text nombre de la spec
   * @return el estado
   */
  public static VersionState parse(String text) {
    for (VersionState s : values()) {
      if (s.wire.equals(text)) {
        return s;
      }
    }
    throw new GuardianException("INVALID_PARAMS", "estado de versión desconocido");
  }

  /**
   * Exige que se pueda emitir o firmar con esta versión.
   *
   * @throws GuardianException {@code VERSION_NOT_ACTIVE} o {@code VERSION_RETIRED}
   */
  public void requireIssue() {
    if (this == RETIRED) {
      throw new GuardianException("VERSION_RETIRED");
    }
    if (this != ACTIVE) {
      throw new GuardianException("VERSION_NOT_ACTIVE");
    }
  }

  /**
   * Exige que se pueda validar o descifrar con esta versión.
   *
   * @throws GuardianException {@code VERSION_RETIRED}
   */
  public void requireValidate() {
    if (this == RETIRED) {
      throw new GuardianException("VERSION_RETIRED");
    }
  }
}
