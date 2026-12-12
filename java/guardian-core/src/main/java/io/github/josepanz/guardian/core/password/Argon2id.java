package io.github.josepanz.guardian.core.password;

import io.github.josepanz.guardian.core.crypto.Bytes;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.bouncycastle.crypto.generators.Argon2BytesGenerator;
import org.bouncycastle.crypto.params.Argon2Parameters;

/**
 * Argon2id (RFC 9106) sobre BouncyCastle, con parámetros OWASP por defecto (m = 19 MiB, t = 2, p =
 * 1), sal de 16 bytes, salida de 32 y formato PHC. Soporta rehash transparente al cambiar los
 * parámetros.
 */
public final class Argon2id {

  /** Memoria por defecto en KiB (19 MiB). */
  public static final int DEFAULT_MEMORY_KIB = 19456;

  /** Iteraciones por defecto. */
  public static final int DEFAULT_ITERATIONS = 2;

  /** Paralelismo por defecto. */
  public static final int DEFAULT_PARALLELISM = 1;

  private static final int SALT_LENGTH = 16;
  private static final int HASH_LENGTH = 32;
  private static final Pattern PHC =
      Pattern.compile(
          "\\$argon2id\\$v=19\\$m=(\\d+),t=(\\d+),p=(\\d+)\\$([A-Za-z0-9+/]+)\\$([A-Za-z0-9+/]+)");
  private static final SecureRandom RANDOM = new SecureRandom();

  private Argon2id() {}

  /**
   * Hash PHC con sal aleatoria y parámetros por defecto.
   *
   * @param password contraseña (se codifica en UTF-8; se borra la copia interna)
   * @return {@code $argon2id$v=19$m=...,t=...,p=...$<sal>$<hash>}
   */
  public static String hash(char[] password) {
    byte[] salt = new byte[SALT_LENGTH];
    RANDOM.nextBytes(salt);
    byte[] pw = utf8(password);
    try {
      return hash(pw, salt);
    } finally {
      Bytes.wipe(pw);
    }
  }

  /**
   * Hash PHC con sal indicada y parámetros por defecto. La sal fija es solo para vectores.
   *
   * @param password contraseña en bytes
   * @param salt sal de 16 bytes
   * @return string PHC
   */
  public static String hash(byte[] password, byte[] salt) {
    byte[] out = raw(password, salt, DEFAULT_MEMORY_KIB, DEFAULT_ITERATIONS, DEFAULT_PARALLELISM);
    String phc = encode(salt, out, DEFAULT_MEMORY_KIB, DEFAULT_ITERATIONS, DEFAULT_PARALLELISM);
    Bytes.wipe(out);
    return phc;
  }

  /**
   * Salida cruda de Argon2id.
   *
   * @param password contraseña en bytes
   * @param salt sal
   * @param memoryKib memoria en KiB
   * @param iterations iteraciones
   * @param parallelism paralelismo
   * @return 32 bytes
   */
  public static byte[] raw(
      byte[] password, byte[] salt, int memoryKib, int iterations, int parallelism) {
    Argon2Parameters params =
        new Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
            .withVersion(Argon2Parameters.ARGON2_VERSION_13)
            .withIterations(iterations)
            .withMemoryAsKB(memoryKib)
            .withParallelism(parallelism)
            .withSalt(salt)
            .build();
    Argon2BytesGenerator gen = new Argon2BytesGenerator();
    gen.init(params);
    byte[] out = new byte[HASH_LENGTH];
    gen.generateBytes(password, out);
    return out;
  }

  /**
   * Verifica una contraseña contra un string PHC en tiempo constante.
   *
   * @param password contraseña
   * @param phc hash guardado
   * @return {@code true} si coincide; {@code false} también ante un PHC mal formado (falla cerrado)
   */
  public static boolean verify(char[] password, String phc) {
    byte[] pw = utf8(password);
    try {
      return verify(pw, phc);
    } finally {
      Bytes.wipe(pw);
    }
  }

  /**
   * Verifica una contraseña en bytes contra un string PHC.
   *
   * @param password contraseña en bytes
   * @param phc hash guardado
   * @return {@code true} si coincide
   */
  public static boolean verify(byte[] password, String phc) {
    Matcher m = PHC.matcher(phc);
    if (!m.matches()) {
      return false;
    }
    byte[] salt = Base64.getDecoder().decode(m.group(4));
    byte[] expected = Base64.getDecoder().decode(m.group(5));
    byte[] actual =
        raw(
            password,
            salt,
            Integer.parseInt(m.group(1)),
            Integer.parseInt(m.group(2)),
            Integer.parseInt(m.group(3)));
    boolean ok = actual.length == expected.length && Bytes.constantTimeEquals(actual, expected);
    Bytes.wipe(actual);
    return ok;
  }

  /**
   * Indica si el hash guardado usa parámetros distintos de los vigentes y conviene recalcularlo al
   * login.
   *
   * @param phc hash guardado
   * @return {@code true} si hace falta rehash
   */
  public static boolean needsRehash(String phc) {
    Matcher m = PHC.matcher(phc);
    return !m.matches()
        || Integer.parseInt(m.group(1)) != DEFAULT_MEMORY_KIB
        || Integer.parseInt(m.group(2)) != DEFAULT_ITERATIONS
        || Integer.parseInt(m.group(3)) != DEFAULT_PARALLELISM;
  }

  private static String encode(byte[] salt, byte[] hash, int m, int t, int p) {
    Base64.Encoder enc = Base64.getEncoder().withoutPadding();
    return "$argon2id$v=19$m="
        + m
        + ",t="
        + t
        + ",p="
        + p
        + "$"
        + enc.encodeToString(salt)
        + "$"
        + enc.encodeToString(hash);
  }

  private static byte[] utf8(char[] chars) {
    ByteBuffer bb = StandardCharsets.UTF_8.encode(CharBuffer.wrap(chars));
    byte[] out = new byte[bb.remaining()];
    bb.get(out);
    Bytes.wipe(bb.array());
    return out;
  }
}
