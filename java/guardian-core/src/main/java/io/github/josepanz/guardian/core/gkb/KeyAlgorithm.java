package io.github.josepanz.guardian.core.gkb;

import io.github.josepanz.guardian.core.GuardianException;

/** Algoritmo declarado de la clave dentro de un key block GKB-1 (lista cerrada). */
public enum KeyAlgorithm {
  /** AES de 256 bits. */
  AES_256("aes-256", 32, 32),
  /** HMAC-SHA256. */
  HMAC_SHA256("hmac-sha256", 32, 128),
  /** Escalar de P-256. */
  EC_P256("ec-p256", 32, 32),
  /** Semilla Ed25519. */
  ED25519("ed25519", 32, 32),
  /** Material sin algoritmo asociado. */
  RAW("raw", 1, 1024);

  private final String wire;
  private final int minLength;
  private final int maxLength;

  KeyAlgorithm(String wire, int minLength, int maxLength) {
    this.wire = wire;
    this.minLength = minLength;
    this.maxLength = maxLength;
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
   * Verifica el largo de la clave.
   *
   * @param length largo en bytes
   * @throws GuardianException {@code INVALID_KEY_LENGTH}
   */
  public void checkLength(int length) {
    if (length < minLength || length > maxLength) {
      throw new GuardianException("INVALID_KEY_LENGTH");
    }
  }

  /**
   * Parsea el nombre.
   *
   * @param text nombre de la spec
   * @return algoritmo
   * @throws GuardianException {@code INVALID_ALG}
   */
  public static KeyAlgorithm parse(String text) {
    for (KeyAlgorithm a : values()) {
      if (a.wire.equals(text)) {
        return a;
      }
    }
    throw new GuardianException("INVALID_ALG");
  }
}
