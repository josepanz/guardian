package io.github.josepanz.guardian.core.crypto;

import io.github.josepanz.guardian.core.GuardianException;
import java.math.BigInteger;
import java.security.AlgorithmParameters;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.ECPoint;
import java.security.spec.ECPrivateKeySpec;
import java.security.spec.ECPublicKeySpec;
import java.util.Arrays;

/** ECDSA P-256 / SHA-256 sobre JCA con firmas en formato JWS ({@code r || s}, 64 bytes). */
public final class EcdsaP256 {

  private static final ECParameterSpec PARAMS = loadParams();

  private EcdsaP256() {}

  private static ECParameterSpec loadParams() {
    try {
      AlgorithmParameters p = AlgorithmParameters.getInstance("EC");
      p.init(new ECGenParameterSpec("secp256r1"));
      return p.getParameterSpec(ECParameterSpec.class);
    } catch (GeneralSecurityException e) {
      throw new ExceptionInInitializerError(e);
    }
  }

  /**
   * Clave pública a partir de las coordenadas.
   *
   * @param x coordenada x (32 bytes big-endian)
   * @param y coordenada y (32 bytes big-endian)
   * @return clave pública JCA
   * @throws GuardianException {@code INVALID_KEY} si el punto no está en la curva
   */
  public static PublicKey publicKey(byte[] x, byte[] y) {
    try {
      ECPoint w = new ECPoint(new BigInteger(1, x), new BigInteger(1, y));
      return KeyFactory.getInstance("EC").generatePublic(new ECPublicKeySpec(w, PARAMS));
    } catch (GeneralSecurityException e) {
      throw new GuardianException("INVALID_KEY", "clave pública EC inválida", e);
    }
  }

  /**
   * Clave privada a partir del escalar.
   *
   * @param d escalar (32 bytes big-endian)
   * @return clave privada JCA
   */
  public static PrivateKey privateKey(byte[] d) {
    try {
      return KeyFactory.getInstance("EC")
          .generatePrivate(new ECPrivateKeySpec(new BigInteger(1, d), PARAMS));
    } catch (GeneralSecurityException e) {
      throw new GuardianException("INVALID_KEY", "clave privada EC inválida", e);
    }
  }

  /**
   * Firma con ES256 (k aleatorio del proveedor).
   *
   * @param key clave privada
   * @param message mensaje
   * @return {@code r || s} de 64 bytes
   */
  public static byte[] sign(PrivateKey key, byte[] message) {
    try {
      Signature s = Signature.getInstance("SHA256withECDSA");
      s.initSign(key);
      s.update(message);
      return derToJws(s.sign());
    } catch (GeneralSecurityException e) {
      throw new GuardianException("CRYPTO_FAILURE", "firma ES256 falló", e);
    }
  }

  /**
   * Verifica ES256. Una firma malformada devuelve {@code false}, nunca lanza.
   *
   * @param key clave pública
   * @param message mensaje
   * @param jws {@code r || s} de 64 bytes
   * @return {@code true} si es válida
   */
  public static boolean verify(PublicKey key, byte[] message, byte[] jws) {
    if (jws.length != 64) {
      return false;
    }
    try {
      Signature s = Signature.getInstance("SHA256withECDSA");
      s.initVerify(key);
      s.update(message);
      return s.verify(jwsToDer(jws));
    } catch (GeneralSecurityException | RuntimeException e) {
      return false;
    }
  }

  private static byte[] jwsToDer(byte[] jws) {
    byte[] r = derInt(Arrays.copyOfRange(jws, 0, 32));
    byte[] s = derInt(Arrays.copyOfRange(jws, 32, 64));
    byte[] out = new byte[2 + r.length + s.length];
    out[0] = 0x30;
    out[1] = (byte) (r.length + s.length);
    System.arraycopy(r, 0, out, 2, r.length);
    System.arraycopy(s, 0, out, 2 + r.length, s.length);
    return out;
  }

  private static byte[] derInt(byte[] be) {
    int start = 0;
    while (start < be.length - 1 && be[start] == 0) {
      start++;
    }
    boolean pad = (be[start] & 0x80) != 0;
    int len = be.length - start + (pad ? 1 : 0);
    byte[] out = new byte[2 + len];
    out[0] = 0x02;
    out[1] = (byte) len;
    System.arraycopy(be, start, out, 2 + (pad ? 1 : 0), be.length - start);
    return out;
  }

  private static byte[] derToJws(byte[] der) {
    int off = 2; // SEQUENCE con longitud corta
    if ((der[1] & 0x80) != 0) {
      off = 2 + (der[1] & 0x7F);
    }
    int rLen = der[off + 1] & 0xFF;
    byte[] r = Arrays.copyOfRange(der, off + 2, off + 2 + rLen);
    int sOff = off + 2 + rLen;
    int sLen = der[sOff + 1] & 0xFF;
    byte[] s = Arrays.copyOfRange(der, sOff + 2, sOff + 2 + sLen);
    byte[] out = new byte[64];
    copyRight(r, out, 0);
    copyRight(s, out, 32);
    return out;
  }

  private static void copyRight(byte[] v, byte[] out, int off) {
    int skip = Math.max(0, v.length - 32);
    int len = v.length - skip;
    System.arraycopy(v, skip, out, off + 32 - len, len);
  }
}
