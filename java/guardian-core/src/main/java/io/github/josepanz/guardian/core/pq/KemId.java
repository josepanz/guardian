package io.github.josepanz.guardian.core.pq;

import io.github.josepanz.guardian.core.GuardianException;

/** KEM de GHE-1 (lista cerrada, spec/GHE-1 §2) con los largos de sus claves y ciphertexts. */
public enum KemId {
  /** X-Wing (X25519 + ML-KEM-768), draft-connolly-cfrg-xwing-kem-11. */
  XWING("xwing", 1216, 1120, 32, 64),
  /** ML-KEM-1024 (FIPS 203). */
  MLKEM1024("mlkem1024", 1568, 1568, 64, 32);

  private final String wire;
  private final int publicKeyLength;
  private final int ciphertextLength;
  private final int seedLength;
  private final int eseedLength;

  KemId(String wire, int publicKeyLength, int ciphertextLength, int seedLength, int eseedLength) {
    this.wire = wire;
    this.publicKeyLength = publicKeyLength;
    this.ciphertextLength = ciphertextLength;
    this.seedLength = seedLength;
    this.eseedLength = eseedLength;
  }

  /**
   * Identificador del formato {@code ghe1.<kemId>.…}.
   *
   * @return {@code xwing} o {@code mlkem1024}
   */
  public String wire() {
    return wire;
  }

  /**
   * Largo de la clave pública.
   *
   * @return bytes
   */
  public int publicKeyLength() {
    return publicKeyLength;
  }

  /**
   * Largo del ciphertext del KEM.
   *
   * @return bytes
   */
  public int ciphertextLength() {
    return ciphertextLength;
  }

  /**
   * Largo de la semilla privada.
   *
   * @return bytes
   */
  public int seedLength() {
    return seedLength;
  }

  int eseedLength() {
    return eseedLength;
  }

  /**
   * Busca un KEM por su identificador.
   *
   * @param text identificador
   * @return el KEM
   * @throws GuardianException {@code UNKNOWN_KEM} si no existe
   */
  public static KemId parse(String text) {
    for (KemId k : values()) {
      if (k.wire.equals(text)) {
        return k;
      }
    }
    throw new GuardianException("UNKNOWN_KEM");
  }
}
