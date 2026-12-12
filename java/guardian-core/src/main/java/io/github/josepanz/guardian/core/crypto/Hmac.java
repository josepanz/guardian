package io.github.josepanz.guardian.core.crypto;

import io.github.josepanz.guardian.core.GuardianException;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/** HMAC y SHA-256 sobre JCA. Una clave vacía se rechaza (JCA no la admite). */
public final class Hmac {

  private Hmac() {}

  /**
   * HMAC con el algoritmo JCA indicado.
   *
   * @param algorithm {@code HmacSHA1}, {@code HmacSHA256} o {@code HmacSHA512}
   * @param key clave (no vacía)
   * @param data mensaje
   * @return código de autenticación
   */
  public static byte[] mac(String algorithm, byte[] key, byte[]... data) {
    try {
      Mac mac = Mac.getInstance(algorithm);
      mac.init(new SecretKeySpec(key, algorithm));
      for (byte[] d : data) {
        mac.update(d);
      }
      return mac.doFinal();
    } catch (GeneralSecurityException | IllegalArgumentException e) {
      throw new GuardianException("CRYPTO_FAILURE", "HMAC no disponible o clave inválida", e);
    }
  }

  /**
   * HMAC-SHA256.
   *
   * @param key clave
   * @param data mensaje (se concatenan los fragmentos)
   * @return 32 bytes
   */
  public static byte[] sha256(byte[] key, byte[]... data) {
    return mac("HmacSHA256", key, data);
  }

  /**
   * SHA-256.
   *
   * @param data entrada (se concatenan los fragmentos)
   * @return 32 bytes
   */
  public static byte[] digest(byte[]... data) {
    try {
      MessageDigest md = MessageDigest.getInstance("SHA-256");
      for (byte[] d : data) {
        md.update(d);
      }
      return md.digest();
    } catch (GeneralSecurityException e) {
      throw new GuardianException("CRYPTO_FAILURE", "SHA-256 no disponible", e);
    }
  }
}
