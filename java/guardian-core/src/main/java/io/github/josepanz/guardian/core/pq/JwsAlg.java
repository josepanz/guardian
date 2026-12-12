package io.github.josepanz.guardian.core.pq;

import io.github.josepanz.guardian.core.GuardianException;

/** Algoritmos de firma JOSE soportados por los perfiles (lista cerrada, spec/PQ-PROFILES §2). */
public enum JwsAlg {
  /** ECDSA P-256 con SHA-256. */
  ES256("ES256"),
  /** ML-DSA-65 (FIPS 204), modo puro y contexto vacío. */
  ML_DSA_65("ML-DSA-65");

  private final String wire;

  JwsAlg(String wire) {
    this.wire = wire;
  }

  /**
   * Identificador JOSE.
   *
   * @return {@code ES256} o {@code ML-DSA-65}
   */
  public String wire() {
    return wire;
  }

  static JwsAlg parseOrNull(String text) {
    for (JwsAlg a : values()) {
      if (a.wire.equals(text)) {
        return a;
      }
    }
    return null;
  }

  /**
   * Parsea un identificador JOSE.
   *
   * @param text identificador
   * @return el algoritmo
   * @throws GuardianException {@code UNSUPPORTED_ALG} si no está en la lista
   */
  public static JwsAlg parse(String text) {
    JwsAlg a = parseOrNull(text);
    if (a == null) {
      throw new GuardianException("UNSUPPORTED_ALG");
    }
    return a;
  }
}
