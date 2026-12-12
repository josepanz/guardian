package io.github.josepanz.guardian.core.codec;

import io.github.josepanz.guardian.core.GuardianException;
import java.math.BigInteger;

/** base62 ({@code 0-9A-Za-z}) big-endian con largo fijo y relleno con {@code 0} a la izquierda. */
public final class B62 {

  private static final String ALPHABET =
      "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
  private static final BigInteger BASE = BigInteger.valueOf(62);

  private B62() {}

  /**
   * Codifica el entero big-endian de {@code data} en exactamente {@code length} caracteres.
   *
   * @param data bytes de entrada
   * @param length largo fijo de salida
   * @return texto b62
   * @throws GuardianException {@code B62_OVERFLOW} si el valor no cabe
   */
  public static String encode(byte[] data, int length) {
    return new String(encodeChars(data, length));
  }

  /**
   * Igual que {@link #encode} pero devuelve {@code char[]}, para valores secretos que no deben
   * pasar por {@code String}.
   *
   * @param data bytes de entrada
   * @param length largo fijo de salida
   * @return caracteres b62
   */
  public static char[] encodeChars(byte[] data, int length) {
    BigInteger v = new BigInteger(1, data);
    char[] out = new char[length];
    for (int i = length - 1; i >= 0; i--) {
      BigInteger[] qr = v.divideAndRemainder(BASE);
      out[i] = ALPHABET.charAt(qr[1].intValue());
      v = qr[0];
    }
    if (v.signum() != 0) {
      throw new GuardianException("B62_OVERFLOW", "el valor no cabe en el largo fijo");
    }
    return out;
  }

  /**
   * Decodifica a entero.
   *
   * @param text texto b62
   * @return valor no negativo
   * @throws GuardianException {@code BAD_ENCODING} si hay caracteres fuera del alfabeto
   */
  public static BigInteger decode(CharSequence text) {
    BigInteger v = BigInteger.ZERO;
    for (int i = 0; i < text.length(); i++) {
      int d = ALPHABET.indexOf(text.charAt(i));
      if (d < 0) {
        throw new GuardianException("BAD_ENCODING", "carácter fuera del alfabeto b62");
      }
      v = v.multiply(BASE).add(BigInteger.valueOf(d));
    }
    return v;
  }

  /**
   * Indica si todos los caracteres pertenecen al alfabeto.
   *
   * @param text texto
   * @return {@code true} si es b62 válido
   */
  public static boolean isValid(CharSequence text) {
    for (int i = 0; i < text.length(); i++) {
      if (ALPHABET.indexOf(text.charAt(i)) < 0) {
        return false;
      }
    }
    return true;
  }
}
