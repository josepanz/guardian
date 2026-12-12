package io.github.josepanz.guardian.core.crypto;

import io.github.josepanz.guardian.core.GuardianException;

/** HKDF-SHA256 (RFC 5869) implementado sobre {@code Mac}; no se usa ninguna librería externa. */
public final class Hkdf {

  private static final int HASH_LEN = 32;
  private static final int MAX_LENGTH = 255 * HASH_LEN;

  private Hkdf() {}

  /**
   * HKDF-Extract. Con salt vacío se usan {@code HashLen} bytes de cero.
   *
   * @param salt sal (puede ser vacía)
   * @param ikm material de entrada
   * @return PRK de 32 bytes
   */
  public static byte[] extract(byte[] salt, byte[] ikm) {
    byte[] key = salt.length == 0 ? new byte[HASH_LEN] : salt;
    return Hmac.sha256(key, ikm);
  }

  /**
   * HKDF-Expand.
   *
   * @param prk clave pseudoaleatoria (al menos 32 bytes recomendados)
   * @param info contexto
   * @param length bytes de salida, como máximo 8160
   * @return OKM
   * @throws GuardianException {@code HKDF_LENGTH} si {@code length} excede 8160
   */
  public static byte[] expand(byte[] prk, byte[] info, int length) {
    if (length < 0 || length > MAX_LENGTH) {
      throw new GuardianException("HKDF_LENGTH");
    }
    byte[] okm = new byte[length];
    byte[] t = new byte[0];
    int pos = 0;
    for (int i = 1; pos < length; i++) {
      byte[] next = Hmac.sha256(prk, t, info, new byte[] {(byte) i});
      Bytes.wipe(t);
      t = next;
      int n = Math.min(HASH_LEN, length - pos);
      System.arraycopy(t, 0, okm, pos, n);
      pos += n;
    }
    Bytes.wipe(t);
    return okm;
  }
}
