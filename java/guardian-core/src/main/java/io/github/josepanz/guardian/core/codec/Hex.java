package io.github.josepanz.guardian.core.codec;

import io.github.josepanz.guardian.core.GuardianException;

/** Hex en minúscula. Utilidad pura (sin estado). */
public final class Hex {

  private static final char[] DIGITS = "0123456789abcdef".toCharArray();

  private Hex() {}

  /**
   * Codifica bytes a hex minúscula.
   *
   * @param data bytes
   * @return texto hex
   */
  public static String encode(byte[] data) {
    char[] out = new char[data.length * 2];
    for (int i = 0; i < data.length; i++) {
      out[2 * i] = DIGITS[(data[i] >> 4) & 0xF];
      out[2 * i + 1] = DIGITS[data[i] & 0xF];
    }
    return new String(out);
  }

  /**
   * Decodifica hex (mayúscula o minúscula).
   *
   * @param hex texto hex de largo par
   * @return bytes
   */
  public static byte[] decode(CharSequence hex) {
    int n = hex.length();
    if ((n & 1) != 0) {
      throw new GuardianException("BAD_ENCODING", "hex de largo impar");
    }
    byte[] out = new byte[n / 2];
    for (int i = 0; i < out.length; i++) {
      int hi = Character.digit(hex.charAt(2 * i), 16);
      int lo = Character.digit(hex.charAt(2 * i + 1), 16);
      if (hi < 0 || lo < 0) {
        throw new GuardianException("BAD_ENCODING", "carácter hex inválido");
      }
      out[i] = (byte) ((hi << 4) | lo);
    }
    return out;
  }
}
