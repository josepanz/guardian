package io.github.josepanz.guardian.core.otp;

import io.github.josepanz.guardian.core.GuardianException;
import io.github.josepanz.guardian.core.crypto.Bytes;
import io.github.josepanz.guardian.core.crypto.Hmac;

/** HOTP (RFC 4226). Funciones puras (utility). */
public final class Hotp {

  private Hotp() {}

  /**
   * Calcula el código HOTP.
   *
   * @param algorithm función hash
   * @param secret secreto de al menos 16 bytes
   * @param counter contador, no negativo
   * @param digits 6 u 8
   * @return código con ceros a la izquierda hasta {@code digits} caracteres
   * @throws GuardianException {@code INVALID_PARAMS}
   */
  public static String generate(HmacAlgorithm algorithm, byte[] secret, long counter, int digits) {
    if (secret.length < 16 || counter < 0 || (digits != 6 && digits != 8)) {
      throw new GuardianException("INVALID_PARAMS");
    }
    byte[] msg = new byte[8];
    for (int i = 7; i >= 0; i--) {
      msg[i] = (byte) (counter >>> (8 * (7 - i)));
    }
    byte[] mac = Hmac.mac(algorithm.jca(), secret, msg);
    int offset = mac[mac.length - 1] & 0x0F;
    long bin =
        ((mac[offset] & 0x7FL) << 24)
            | ((mac[offset + 1] & 0xFFL) << 16)
            | ((mac[offset + 2] & 0xFFL) << 8)
            | (mac[offset + 3] & 0xFFL);
    Bytes.wipe(mac);
    long mod = digits == 6 ? 1_000_000L : 100_000_000L;
    String code = Long.toString(bin % mod);
    StringBuilder sb = new StringBuilder(digits);
    for (int i = code.length(); i < digits; i++) {
      sb.append('0');
    }
    return sb.append(code).toString();
  }
}
