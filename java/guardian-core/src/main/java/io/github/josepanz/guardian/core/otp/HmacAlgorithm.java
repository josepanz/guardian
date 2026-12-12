package io.github.josepanz.guardian.core.otp;

import io.github.josepanz.guardian.core.GuardianException;

/** Función hash de HOTP/TOTP (RFC 4226 y 6238). */
public enum HmacAlgorithm {
  /** HMAC-SHA1. */
  SHA1("HmacSHA1"),
  /** HMAC-SHA256. */
  SHA256("HmacSHA256"),
  /** HMAC-SHA512. */
  SHA512("HmacSHA512");

  private final String jca;

  HmacAlgorithm(String jca) {
    this.jca = jca;
  }

  String jca() {
    return jca;
  }

  /**
   * Parsea {@code SHA1}, {@code SHA256} o {@code SHA512}.
   *
   * @param text nombre
   * @return algoritmo
   * @throws GuardianException {@code INVALID_PARAMS}
   */
  public static HmacAlgorithm parse(String text) {
    for (HmacAlgorithm a : values()) {
      if (a.name().equals(text)) {
        return a;
      }
    }
    throw new GuardianException("INVALID_PARAMS", "algoritmo HOTP desconocido");
  }
}
