package io.github.josepanz.guardian.core.sss;

import io.github.josepanz.guardian.core.GuardianException;
import io.github.josepanz.guardian.core.codec.B64u;
import io.github.josepanz.guardian.core.crypto.Bytes;
import java.util.Arrays;

/**
 * Share de SSS-1 (12 + L bytes). {@code toString} nunca muestra el contenido; {@link #encode()} se
 * usa solo para imprimir o transcribir el share a su custodio.
 */
public final class Share {

  private final byte[] setId;
  private final int k;
  private final int n;
  private final int index;
  private final byte[] checksum;
  private final byte[] y;

  Share(byte[] setId, int k, int n, int index, byte[] checksum, byte[] y) {
    this.setId = setId;
    this.k = k;
    this.n = n;
    this.index = index;
    this.checksum = checksum;
    this.y = y;
  }

  /**
   * Identificador del reparto (4 bytes).
   *
   * @return copia del setId
   */
  public byte[] setId() {
    return setId.clone();
  }

  /**
   * Umbral.
   *
   * @return {@code k}
   */
  public int threshold() {
    return k;
  }

  /**
   * Cantidad total de shares.
   *
   * @return {@code n}
   */
  public int total() {
    return n;
  }

  /**
   * Índice {@code x} de este share (1..n).
   *
   * @return índice
   */
  public int index() {
    return index;
  }

  /**
   * Checksum del secreto (4 bytes).
   *
   * @return copia del checksum
   */
  public byte[] checksum() {
    return checksum.clone();
  }

  /**
   * Valores {@code y}, un byte por byte del secreto.
   *
   * @return copia de y
   */
  public byte[] y() {
    return y.clone();
  }

  /**
   * Texto {@code sss1.<b64u>}. Para imprimir una sola vez al custodio.
   *
   * @return representación textual
   */
  public String encode() {
    byte[] bin = new byte[12 + y.length];
    bin[0] = 1;
    System.arraycopy(setId, 0, bin, 1, 4);
    bin[5] = (byte) k;
    bin[6] = (byte) n;
    bin[7] = (byte) index;
    System.arraycopy(checksum, 0, bin, 8, 4);
    System.arraycopy(y, 0, bin, 12, y.length);
    String out = "sss1." + B64u.encode(bin);
    Bytes.wipe(bin);
    return out;
  }

  /**
   * Parsea un share.
   *
   * @param text texto {@code sss1.<b64u>}
   * @return share
   * @throws GuardianException {@code INVALID_SHARE}
   */
  public static Share parse(String text) {
    if (!text.startsWith("sss1.")) {
      throw new GuardianException("INVALID_SHARE");
    }
    byte[] bin;
    try {
      bin = B64u.decode(text.substring(5));
    } catch (GuardianException e) {
      throw new GuardianException("INVALID_SHARE");
    }
    int len = bin.length - 12;
    if (bin.length < 12 || bin[0] != 1 || len < 16 || len > 1024) {
      throw new GuardianException("INVALID_SHARE");
    }
    int k = bin[5] & 0xFF;
    int n = bin[6] & 0xFF;
    int x = bin[7] & 0xFF;
    if (k < 2 || n < k || x == 0 || x > n) {
      throw new GuardianException("INVALID_SHARE");
    }
    return new Share(
        Arrays.copyOfRange(bin, 1, 5),
        k,
        n,
        x,
        Arrays.copyOfRange(bin, 8, 12),
        Arrays.copyOfRange(bin, 12, bin.length));
  }

  /** Borra el contenido en memoria (best-effort). */
  public void wipe() {
    Bytes.wipe(y);
  }

  @Override
  public String toString() {
    return "Share[index=" + index + ", " + k + "-of-" + n + ", y=***]";
  }
}
