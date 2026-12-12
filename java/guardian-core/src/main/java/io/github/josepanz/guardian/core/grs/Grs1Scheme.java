package io.github.josepanz.guardian.core.grs;

import io.github.josepanz.guardian.core.GuardianException;

/**
 * Esquemas de firma de GRS-1. El esquema del header debe coincidir con el algoritmo registrado para
 * el kid.
 */
public enum Grs1Scheme {
  /** HMAC-SHA256 con clave compartida. */
  HMAC_SHA256("GRS1-HMAC-SHA256"),
  /** ECDSA P-256 con SHA-256. */
  ES256("GRS1-ES256"),
  /** Ed25519 puro. */
  ED25519("GRS1-ED25519"),
  /** ML-DSA-65 con contexto {@code GRS1-MLDSA65} (spec/PQ-PROFILES §8). */
  MLDSA65("GRS1-MLDSA65");

  private final String wire;

  Grs1Scheme(String wire) {
    this.wire = wire;
  }

  /**
   * Nombre en el header {@code Authorization}.
   *
   * @return nombre textual
   */
  public String wire() {
    return wire;
  }

  /**
   * Largo de la firma en bytes.
   *
   * @return 32 para HMAC, 64 para los asimétricos
   */
  public int signatureLength() {
    if (this == HMAC_SHA256) {
      return 32;
    }
    return this == MLDSA65 ? 3309 : 64;
  }

  /**
   * Parsea el esquema.
   *
   * @param text nombre del esquema
   * @return esquema
   * @throws GuardianException {@code UNSUPPORTED_SCHEME}
   */
  public static Grs1Scheme parse(String text) {
    for (Grs1Scheme s : values()) {
      if (s.wire.equals(text)) {
        return s;
      }
    }
    throw new GuardianException("UNSUPPORTED_SCHEME");
  }
}
