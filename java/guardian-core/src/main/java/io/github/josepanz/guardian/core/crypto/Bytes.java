package io.github.josepanz.guardian.core.crypto;

import java.security.MessageDigest;
import java.util.Arrays;

/** Utilidades de bytes: concatenación, borrado best-effort y comparación en tiempo constante. */
public final class Bytes {

  private Bytes() {}

  /**
   * Concatena arreglos.
   *
   * @param parts arreglos
   * @return nuevo arreglo
   */
  public static byte[] concat(byte[]... parts) {
    int n = 0;
    for (byte[] p : parts) {
      n += p.length;
    }
    byte[] out = new byte[n];
    int off = 0;
    for (byte[] p : parts) {
      System.arraycopy(p, 0, out, off, p.length);
      off += p.length;
    }
    return out;
  }

  /**
   * Borra el contenido (best-effort; la JVM puede haber copiado el arreglo).
   *
   * @param data arreglo a poner en cero, puede ser {@code null}
   */
  public static void wipe(byte[] data) {
    if (data != null) {
      Arrays.fill(data, (byte) 0);
    }
  }

  /**
   * Borra el contenido de un arreglo de caracteres.
   *
   * @param data arreglo a poner en cero, puede ser {@code null}
   */
  public static void wipe(char[] data) {
    if (data != null) {
      Arrays.fill(data, '\0');
    }
  }

  /**
   * Comparación en tiempo constante ({@link MessageDigest#isEqual}).
   *
   * @param a primer arreglo
   * @param b segundo arreglo
   * @return {@code true} si son iguales
   */
  public static boolean constantTimeEquals(byte[] a, byte[] b) {
    return MessageDigest.isEqual(a, b);
  }
}
