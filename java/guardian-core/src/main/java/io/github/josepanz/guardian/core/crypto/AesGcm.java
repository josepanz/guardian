package io.github.josepanz.guardian.core.crypto;

import io.github.josepanz.guardian.core.GuardianException;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/** AES-256-GCM sobre JCA con IV de 12 bytes y tag de 16 al final del ciphertext. */
public final class AesGcm {

  /** Largo del IV en bytes. */
  public static final int IV_LENGTH = 12;

  /** Largo del tag en bytes. */
  public static final int TAG_LENGTH = 16;

  private static final SecureRandom RANDOM = new SecureRandom();

  private AesGcm() {}

  /**
   * Genera un IV aleatorio con CSPRNG. El código de producción no admite IV inyectado.
   *
   * @return 12 bytes
   */
  public static byte[] randomIv() {
    byte[] iv = new byte[IV_LENGTH];
    RANDOM.nextBytes(iv);
    return iv;
  }

  /**
   * Cifra.
   *
   * @param key clave de 32 bytes
   * @param iv IV de 12 bytes, nunca reutilizado con la misma clave
   * @param aad datos autenticados
   * @param plaintext texto plano (puede ser vacío)
   * @return {@code ct || tag}
   */
  public static byte[] encrypt(byte[] key, byte[] iv, byte[] aad, byte[] plaintext) {
    try {
      Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
      c.init(
          Cipher.ENCRYPT_MODE,
          new SecretKeySpec(key, "AES"),
          new GCMParameterSpec(TAG_LENGTH * 8, iv));
      c.updateAAD(aad);
      return c.doFinal(plaintext);
    } catch (GeneralSecurityException e) {
      throw new GuardianException("CRYPTO_FAILURE", "AES-GCM no pudo cifrar", e);
    }
  }

  /**
   * Descifra y autentica.
   *
   * @param key clave de 32 bytes
   * @param iv IV de 12 bytes
   * @param aad datos autenticados esperados
   * @param ciphertext {@code ct || tag}
   * @return texto plano
   * @throws GuardianException {@code DECRYPT_FAILED} sin distinguir el motivo
   */
  public static byte[] decrypt(byte[] key, byte[] iv, byte[] aad, byte[] ciphertext) {
    try {
      Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
      c.init(
          Cipher.DECRYPT_MODE,
          new SecretKeySpec(key, "AES"),
          new GCMParameterSpec(TAG_LENGTH * 8, iv));
      c.updateAAD(aad);
      return c.doFinal(ciphertext);
    } catch (GeneralSecurityException e) {
      throw new GuardianException("DECRYPT_FAILED");
    }
  }
}
