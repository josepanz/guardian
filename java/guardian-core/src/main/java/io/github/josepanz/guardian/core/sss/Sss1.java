package io.github.josepanz.guardian.core.sss;

import io.github.josepanz.guardian.core.GuardianException;
import io.github.josepanz.guardian.core.crypto.Bytes;
import io.github.josepanz.guardian.core.crypto.Hmac;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Comparator;
import java.util.List;

/**
 * SSS-1: Shamir k-de-n sobre GF(256), byte a byte, con checksum HMAC del secreto. Funciones puras
 * (utility). Coeficientes y setId salen de {@code SecureRandom}; la variante con aleatoriedad
 * inyectada es solo para vectores.
 */
public final class Sss1 {

  private static final SecureRandom RANDOM = new SecureRandom();
  private static final byte[] LABEL = "sss1-checksum".getBytes(StandardCharsets.US_ASCII);

  private Sss1() {}

  /**
   * Divide un secreto.
   *
   * @param secret secreto de 16 a 1024 bytes (alta entropía)
   * @param k umbral, 2 o más
   * @param n cantidad de shares, hasta 255
   * @return {@code n} shares con índices 1..n
   * @throws GuardianException {@code INVALID_PARAMS}
   */
  public static List<Share> split(byte[] secret, int k, int n) {
    byte[] setId = new byte[4];
    RANDOM.nextBytes(setId);
    int coeffLen = k >= 2 ? secret.length * (k - 1) : 0;
    byte[] coeffs = new byte[Math.max(coeffLen, 0)];
    RANDOM.nextBytes(coeffs);
    try {
      return split(secret, k, n, setId, coeffs);
    } finally {
      Bytes.wipe(coeffs);
    }
  }

  /** Variante con setId y coeficientes inyectados: solo para vectores de prueba. */
  static List<Share> split(byte[] secret, int k, int n, byte[] setId, byte[] coeffs) {
    if (k < 2
        || k > n
        || n > 255
        || secret.length < 16
        || secret.length > 1024
        || setId.length != 4) {
      throw new GuardianException("INVALID_PARAMS");
    }
    if (coeffs.length != secret.length * (k - 1)) {
      throw new GuardianException("INVALID_PARAMS");
    }
    byte[] checksum = checksum(secret);
    List<Share> out = new ArrayList<Share>(n);
    for (int x = 1; x <= n; x++) {
      byte[] y = new byte[secret.length];
      for (int j = 0; j < secret.length; j++) {
        int acc = 0;
        for (int i = k - 1; i >= 1; i--) {
          acc = Gf256.mul(acc, x) ^ (coeffs[j * (k - 1) + (i - 1)] & 0xFF);
        }
        y[j] = (byte) (Gf256.mul(acc, x) ^ (secret[j] & 0xFF));
      }
      out.add(new Share(setId.clone(), k, n, x, checksum.clone(), y));
    }
    return out;
  }

  /**
   * Recombina el secreto con al menos {@code k} shares.
   *
   * @param shares shares en texto {@code sss1.<b64u>}
   * @return secreto (el llamador debe borrarlo)
   * @throws GuardianException {@code INVALID_SHARE}, {@code SET_MISMATCH}, {@code DUPLICATE_INDEX},
   *     {@code INSUFFICIENT_SHARES} o {@code CHECKSUM_MISMATCH}
   */
  public static byte[] combine(List<String> shares) {
    List<Share> parsed = new ArrayList<Share>(shares.size());
    for (String s : shares) {
      parsed.add(Share.parse(s));
    }
    return combineShares(parsed);
  }

  /**
   * Recombina a partir de shares ya parseados.
   *
   * @param shares shares
   * @return secreto (el llamador debe borrarlo)
   */
  public static byte[] combineShares(List<Share> shares) {
    if (shares.isEmpty()) {
      throw new GuardianException("INSUFFICIENT_SHARES");
    }
    Share first = shares.get(0);
    for (Share s : shares) {
      if (!Arrays.equals(s.setId(), first.setId())
          || s.threshold() != first.threshold()
          || s.total() != first.total()
          || !Arrays.equals(s.checksum(), first.checksum())
          || s.y().length != first.y().length) {
        throw new GuardianException("SET_MISMATCH");
      }
    }
    for (int i = 0; i < shares.size(); i++) {
      for (int j = i + 1; j < shares.size(); j++) {
        if (shares.get(i).index() == shares.get(j).index()) {
          throw new GuardianException("DUPLICATE_INDEX");
        }
      }
    }
    int k = first.threshold();
    if (shares.size() < k) {
      throw new GuardianException("INSUFFICIENT_SHARES");
    }
    List<Share> sorted = new ArrayList<Share>(shares);
    Collections.sort(
        sorted,
        new Comparator<Share>() {
          @Override
          public int compare(Share a, Share b) {
            return Integer.compare(a.index(), b.index());
          }
        });
    List<Share> used = sorted.subList(0, k);
    int len = first.y().length;
    int[] lagrange = new int[k];
    for (int i = 0; i < k; i++) {
      int xi = used.get(i).index();
      int num = 1;
      int den = 1;
      for (int m = 0; m < k; m++) {
        if (m != i) {
          int xm = used.get(m).index();
          num = Gf256.mul(num, xm);
          den = Gf256.mul(den, xm ^ xi);
        }
      }
      lagrange[i] = Gf256.mul(num, Gf256.inv(den));
    }
    byte[] secret = new byte[len];
    for (int i = 0; i < k; i++) {
      byte[] y = used.get(i).y();
      for (int j = 0; j < len; j++) {
        secret[j] ^= (byte) Gf256.mul(y[j], lagrange[i]);
      }
      Bytes.wipe(y);
    }
    if (!Bytes.constantTimeEquals(checksum(secret), first.checksum())) {
      Bytes.wipe(secret);
      throw new GuardianException("CHECKSUM_MISMATCH");
    }
    return secret;
  }

  /**
   * Checksum del secreto: {@code HMAC-SHA256(secret, "sss1-checksum")[0..4]}.
   *
   * @param secret secreto
   * @return 4 bytes
   */
  public static byte[] checksum(byte[] secret) {
    return Arrays.copyOfRange(Hmac.sha256(secret, LABEL), 0, 4);
  }
}
