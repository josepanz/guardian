package io.github.josepanz.guardian.core.gak;

import io.github.josepanz.guardian.core.GuardianException;
import io.github.josepanz.guardian.core.codec.B62;
import io.github.josepanz.guardian.core.codec.Lp;
import io.github.josepanz.guardian.core.crypto.Bytes;
import io.github.josepanz.guardian.core.crypto.Hmac;
import io.github.josepanz.guardian.core.gkd.Keyring;
import io.github.josepanz.guardian.core.gkd.Purpose;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.regex.Pattern;
import java.util.zip.CRC32;

/**
 * GAK-1: formato de API key derivada. Funciones puras (patrón: utility); la validación en capas
 * vive en {@link ApiKeyValidator}. El kid sale de {@link SecureRandom}; el sobrecargado con kid
 * fijo es solo para vectores.
 */
public final class Gak1 {

  private static final Pattern PREFIX = Pattern.compile("[a-z]{2,8}");
  private static final Pattern ENV = Pattern.compile("[a-z0-9]{2,8}");
  private static final SecureRandom RANDOM = new SecureRandom();
  private static final int KID_CHARS = 17;
  private static final int SECRET_CHARS = 43;
  private static final int CHECK_CHARS = 6;

  private Gak1() {}

  /**
   * Emite una key derivada nueva (no guarda el secreto).
   *
   * @param keyring master keys; la versión debe estar {@code active}
   * @param prefix prefijo {@code [a-z]{2,8}}
   * @param env entorno {@code [a-z0-9]{2,8}}
   * @param version versión de la master key
   * @param tenant tenant (valor de segmento no vacío)
   * @param client cliente (valor de segmento no vacío)
   * @param generation generación, 1 o más
   * @return la key y su kid
   */
  public static GeneratedApiKey generate(
      Keyring keyring,
      String prefix,
      String env,
      long version,
      String tenant,
      String client,
      long generation) {
    byte[] kid = new byte[12];
    RANDOM.nextBytes(kid);
    return generate(keyring, prefix, env, version, tenant, client, generation, kid);
  }

  /** Variante con kid inyectado: solo para vectores de prueba. */
  static GeneratedApiKey generate(
      Keyring keyring,
      String prefix,
      String env,
      long version,
      String tenant,
      String client,
      long generation,
      byte[] kidBytes) {
    if (!PREFIX.matcher(prefix).matches()) {
      throw new GuardianException("BAD_PREFIX");
    }
    if (!ENV.matcher(env).matches()) {
      throw new GuardianException("BAD_ENV");
    }
    if (kidBytes.length != 12) {
      throw new GuardianException("BAD_KID");
    }
    if (generation < 1) {
      throw new GuardianException("INVALID_PARAMS", "la generación es 1 o más");
    }
    String kid = B62.encode(kidBytes, KID_CHARS);
    byte[] sk = deriveKey(keyring, true, version, tenant, client, generation);
    byte[] mac = secretMac(sk, kid, env);
    Bytes.wipe(sk);
    char[] secret = B62.encodeChars(mac, SECRET_CHARS);
    Bytes.wipe(mac);
    String head = prefix + "_" + env + "_" + kid + "_";
    char[] body = new char[head.length() + secret.length];
    head.getChars(0, head.length(), body, 0);
    System.arraycopy(secret, 0, body, head.length(), secret.length);
    Bytes.wipe(secret);
    char[] check = crcB62(body, body.length);
    char[] key = new char[body.length + 1 + CHECK_CHARS];
    System.arraycopy(body, 0, key, 0, body.length);
    key[body.length] = '_';
    System.arraycopy(check, 0, key, body.length + 1, CHECK_CHARS);
    Bytes.wipe(body);
    return new GeneratedApiKey(key, kid);
  }

  /**
   * Re-emite la key de un {@code kid} existente en la generación indicada (rotación: mismo {@code
   * kid}, {@code generation++}). Es la derivación de {@link #generate} con el kid ya registrado.
   *
   * @param keyring master keys; la versión debe estar {@code active}
   * @param prefix prefijo {@code [a-z]{2,8}}
   * @param env entorno {@code [a-z0-9]{2,8}}
   * @param version versión de la master key
   * @param tenant tenant
   * @param client cliente
   * @param generation generación, 1 o más
   * @param kid kid de 17 caracteres b62 ya registrado
   * @return la key de esa generación
   */
  public static GeneratedApiKey reissue(
      Keyring keyring,
      String prefix,
      String env,
      long version,
      String tenant,
      String client,
      long generation,
      String kid) {
    if (kid == null || kid.length() != KID_CHARS) {
      throw new GuardianException("BAD_KID");
    }
    BigInteger value = B62.decode(kid);
    if (value.bitLength() > 96) {
      throw new GuardianException("BAD_KID");
    }
    byte[] raw = value.toByteArray();
    byte[] kidBytes = new byte[12];
    int len = Math.min(raw.length, 12);
    System.arraycopy(raw, raw.length - len, kidBytes, 12 - len, len);
    return generate(keyring, prefix, env, version, tenant, client, generation, kidBytes);
  }

  /**
   * Parsea y valida formato y CRC (capas 1 y 2) y, si se indica, el prefijo (capa 3).
   *
   * @param key key presentada
   * @param expectedPrefix prefijo configurado o {@code null} para no exigirlo
   * @return partes de la key
   * @throws GuardianException {@code BAD_FORMAT}, {@code BAD_CRC} o {@code PREFIX_MISMATCH}
   */
  public static ParsedApiKey parse(char[] key, String expectedPrefix) {
    int[] cut = new int[4];
    int found = 0;
    for (int i = 0; i < key.length; i++) {
      if (key[i] == '_') {
        if (found == 4) {
          throw new GuardianException("BAD_FORMAT");
        }
        cut[found++] = i;
      }
    }
    if (found != 4) {
      throw new GuardianException("BAD_FORMAT");
    }
    String prefix = new String(key, 0, cut[0]);
    String env = new String(key, cut[0] + 1, cut[1] - cut[0] - 1);
    String kid = new String(key, cut[1] + 1, cut[2] - cut[1] - 1);
    char[] secret = java.util.Arrays.copyOfRange(key, cut[2] + 1, cut[3]);
    char[] check = java.util.Arrays.copyOfRange(key, cut[3] + 1, key.length);
    try {
      if (!PREFIX.matcher(prefix).matches()
          || !ENV.matcher(env).matches()
          || kid.length() != KID_CHARS
          || secret.length != SECRET_CHARS
          || check.length != CHECK_CHARS
          || !B62.isValid(kid)
          || !B62.isValid(CharBuffer.wrap(secret))
          || !B62.isValid(CharBuffer.wrap(check))
          || B62.decode(kid).bitLength() > 96
          || B62.decode(CharBuffer.wrap(secret)).bitLength() > 256) {
        throw new GuardianException("BAD_FORMAT");
      }
      char[] expected = crcB62(key, cut[3]);
      boolean crcOk = constantTimeEquals(expected, check);
      Bytes.wipe(expected);
      if (!crcOk) {
        throw new GuardianException("BAD_CRC");
      }
      if (expectedPrefix != null && !expectedPrefix.equals(prefix)) {
        throw new GuardianException("PREFIX_MISMATCH");
      }
      return new ParsedApiKey(prefix, env, kid, secret, new String(check));
    } catch (GuardianException e) {
      Bytes.wipe(secret);
      throw e;
    }
  }

  /**
   * Modo importado: {@code HMAC-SHA256(SK("apikey-lookup", v, []), credencial UTF-8)}.
   *
   * @param keyring master keys; la versión debe estar {@code active}
   * @param version versión de la master key
   * @param credential credencial completa presentada
   * @return hash con clave de 32 bytes, apto para guardar
   */
  public static byte[] importedLookup(Keyring keyring, long version, char[] credential) {
    byte[] sk = keyring.deriveForIssue(Purpose.APIKEY_LOOKUP, version);
    byte[] cred = utf8(credential);
    try {
      return Hmac.sha256(sk, cred);
    } finally {
      Bytes.wipe(sk);
      Bytes.wipe(cred);
    }
  }

  /**
   * Compara en tiempo constante el lookup de una credencial importada con el guardado.
   *
   * @param keyring master keys; la versión no puede estar {@code retired}
   * @param version versión con la que se guardó el lookup
   * @param credential credencial presentada
   * @param stored lookup guardado
   * @return {@code true} si coincide
   */
  public static boolean verifyImported(
      Keyring keyring, long version, char[] credential, byte[] stored) {
    byte[] sk = keyring.deriveForValidation(Purpose.APIKEY_LOOKUP, version);
    byte[] cred = utf8(credential);
    try {
      return Bytes.constantTimeEquals(Hmac.sha256(sk, cred), stored);
    } finally {
      Bytes.wipe(sk);
      Bytes.wipe(cred);
    }
  }

  /** Recalcula el secreto b62 (43 caracteres) de una generación, para validación. */
  static byte[] recomputeSecret(
      Keyring keyring,
      long version,
      String tenant,
      String client,
      long generation,
      String kid,
      String env) {
    byte[] sk = deriveKey(keyring, false, version, tenant, client, generation);
    byte[] mac = secretMac(sk, kid, env);
    Bytes.wipe(sk);
    byte[] secret = B62.encode(mac, SECRET_CHARS).getBytes(StandardCharsets.US_ASCII);
    Bytes.wipe(mac);
    return secret;
  }

  private static byte[] deriveKey(
      Keyring keyring, boolean issue, long version, String tenant, String client, long generation) {
    String[] segments = {"tenant:" + tenant, "client:" + client, "gen:" + generation};
    return issue
        ? keyring.deriveForIssue(Purpose.APIKEY, version, segments)
        : keyring.deriveForValidation(Purpose.APIKEY, version, segments);
  }

  private static byte[] secretMac(byte[] sk, String kid, String env) {
    return Hmac.sha256(sk, Lp.builder().raw("gak1").lp(kid).lp(env).build());
  }

  private static char[] crcB62(char[] body, int length) {
    byte[] ascii = new byte[length];
    for (int i = 0; i < length; i++) {
      ascii[i] = (byte) body[i];
    }
    CRC32 crc = new CRC32();
    crc.update(ascii);
    Bytes.wipe(ascii);
    long v = crc.getValue();
    byte[] be = {(byte) (v >>> 24), (byte) (v >>> 16), (byte) (v >>> 8), (byte) v};
    return B62.encodeChars(be, CHECK_CHARS);
  }

  private static boolean constantTimeEquals(char[] a, char[] b) {
    byte[] x = new byte[a.length];
    byte[] y = new byte[b.length];
    for (int i = 0; i < a.length; i++) {
      x[i] = (byte) a[i];
    }
    for (int i = 0; i < b.length; i++) {
      y[i] = (byte) b[i];
    }
    boolean eq = Bytes.constantTimeEquals(x, y);
    Bytes.wipe(x);
    Bytes.wipe(y);
    return eq;
  }

  private static byte[] utf8(char[] chars) {
    ByteBuffer bb = StandardCharsets.UTF_8.encode(CharBuffer.wrap(chars));
    byte[] out = new byte[bb.remaining()];
    bb.get(out);
    Bytes.wipe(bb.array());
    return out;
  }
}
