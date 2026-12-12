package io.github.josepanz.guardian.core.otp;

import io.github.josepanz.guardian.core.GuardianException;
import io.github.josepanz.guardian.core.crypto.Bytes;
import io.github.josepanz.guardian.core.password.Argon2id;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.regex.Pattern;

/**
 * Códigos de recuperación: 10 bytes aleatorios, alfabeto de 32 símbolos sin I, L, O ni U, mostrados
 * como {@code XXXXX-XXXXX} y guardados con Argon2id (PHC). Se muestran una sola vez y se consumen
 * al usarse.
 */
public final class RecoveryCodes {

  private static final char[] ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ".toCharArray();
  private static final Pattern NORMALIZED = Pattern.compile("[0-9A-HJKMNP-TV-Z]{10}");
  private static final SecureRandom RANDOM = new SecureRandom();

  private RecoveryCodes() {}

  /**
   * Genera un código nuevo.
   *
   * @return código {@code XXXXX-XXXXX} (el llamador debe borrarlo)
   */
  public static char[] generate() {
    byte[] random = new byte[10];
    RANDOM.nextBytes(random);
    try {
      return generate(random);
    } finally {
      Bytes.wipe(random);
    }
  }

  /** Variante con bytes inyectados: solo para vectores de prueba. */
  static char[] generate(byte[] random) {
    if (random.length != 10) {
      throw new GuardianException("INVALID_PARAMS");
    }
    char[] out = new char[11];
    for (int i = 0; i < 10; i++) {
      out[i < 5 ? i : i + 1] = ALPHABET[random[i] & 31];
    }
    out[5] = '-';
    return out;
  }

  /**
   * Normaliza lo que tipea el usuario: sin guiones ni espacios, en mayúscula.
   *
   * @param code texto ingresado
   * @return 10 símbolos en ASCII
   * @throws GuardianException {@code INVALID_CODE_FORMAT}
   */
  public static String normalize(String code) {
    StringBuilder sb = new StringBuilder();
    for (int i = 0; i < code.length(); i++) {
      char c = code.charAt(i);
      if (c != '-' && !Character.isWhitespace(c)) {
        sb.append(Character.toUpperCase(c));
      }
    }
    String n = sb.toString();
    if (!NORMALIZED.matcher(n).matches()) {
      throw new GuardianException("INVALID_CODE_FORMAT");
    }
    return n;
  }

  /**
   * Hash PHC a guardar (sal aleatoria de 16 bytes).
   *
   * @param code código tal como lo escribe el usuario
   * @return string PHC de Argon2id
   */
  public static String hash(String code) {
    byte[] salt = new byte[16];
    RANDOM.nextBytes(salt);
    return hash(code, salt);
  }

  /** Variante con sal inyectada: solo para vectores de prueba. */
  static String hash(String code, byte[] salt) {
    byte[] pw = normalize(code).getBytes(StandardCharsets.US_ASCII);
    try {
      return Argon2id.hash(pw, salt);
    } finally {
      Bytes.wipe(pw);
    }
  }

  /**
   * Verifica un código contra el PHC guardado en tiempo constante. Un formato inválido devuelve
   * {@code false}.
   *
   * @param code código ingresado
   * @param phc hash guardado
   * @return {@code true} si coincide
   */
  public static boolean verify(String code, String phc) {
    byte[] pw;
    try {
      pw = normalize(code).getBytes(StandardCharsets.US_ASCII);
    } catch (GuardianException e) {
      return false;
    }
    try {
      return Argon2id.verify(pw, phc);
    } finally {
      Bytes.wipe(pw);
    }
  }
}
