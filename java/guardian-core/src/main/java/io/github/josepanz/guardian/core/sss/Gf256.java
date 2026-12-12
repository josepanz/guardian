package io.github.josepanz.guardian.core.sss;

import io.github.josepanz.guardian.core.GuardianException;

/**
 * Aritmética en GF(256) con el polinomio de AES (0x11B). Sin ramas ni tablas dependientes del
 * secreto.
 */
public final class Gf256 {

  private Gf256() {}

  /**
   * Producto en GF(256).
   *
   * @param a elemento 0..255
   * @param b elemento 0..255
   * @return {@code a * b}
   */
  public static int mul(int a, int b) {
    int x = a & 0xFF;
    int y = b & 0xFF;
    int r = 0;
    for (int i = 0; i < 8; i++) {
      r ^= x & -(y & 1);
      int hi = (x >> 7) & 1;
      x = (x << 1) & 0xFF;
      x ^= 0x1B & -hi;
      y >>= 1;
    }
    return r;
  }

  /**
   * Inverso multiplicativo ({@code a^254}).
   *
   * @param a elemento distinto de cero
   * @return inverso
   * @throws GuardianException {@code DIVISION_BY_ZERO} si {@code a == 0}
   */
  public static int inv(int a) {
    if ((a & 0xFF) == 0) {
      throw new GuardianException("DIVISION_BY_ZERO");
    }
    int result = 1;
    int base = a & 0xFF;
    for (int e = 254; e > 0; e >>= 1) {
      if ((e & 1) != 0) {
        result = mul(result, base);
      }
      base = mul(base, base);
    }
    return result;
  }
}
