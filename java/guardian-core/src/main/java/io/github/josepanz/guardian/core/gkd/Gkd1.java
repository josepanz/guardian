package io.github.josepanz.guardian.core.gkd;

import io.github.josepanz.guardian.core.GuardianException;
import io.github.josepanz.guardian.core.codec.Lp;
import io.github.josepanz.guardian.core.crypto.Bytes;
import io.github.josepanz.guardian.core.crypto.Hkdf;
import io.github.josepanz.guardian.core.crypto.Hmac;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.regex.Pattern;

/**
 * GKD-1: derivación jerárquica de claves con HKDF-SHA256. Funciones puras sin estado (patrón:
 * utility); el manejo de versiones y estados vive en {@link Keyring}.
 */
public final class Gkd1 {

  /** Versión máxima representable (2^32 - 1). */
  public static final long MAX_VERSION = 0xFFFFFFFFL;

  private static final byte[] SALT =
      Hmac.digest("guardian/gkd/1".getBytes(StandardCharsets.US_ASCII));
  private static final Pattern SEGMENT_TYPE = Pattern.compile("[a-z][a-z0-9-]{0,31}");

  private Gkd1() {}

  /**
   * {@code PRK_v = HKDF-Extract(SHA-256("guardian/gkd/1"), ROOT_v)}.
   *
   * @param root master key de al menos 32 bytes
   * @return PRK de 32 bytes
   * @throws GuardianException {@code ROOT_TOO_SHORT}
   */
  public static byte[] prk(byte[] root) {
    if (root.length < 32) {
      throw new GuardianException("ROOT_TOO_SHORT");
    }
    return Hkdf.extract(SALT, root);
  }

  /**
   * {@code SK(purpose, v, [s1..sn])}.
   *
   * @param root master key de la versión
   * @param purpose propósito
   * @param version versión entre 1 y 2^32 - 1
   * @param segments segmentos {@code tipo:valor}
   * @return clave de 32 bytes (el llamador debería borrarla al terminar)
   */
  public static byte[] derive(byte[] root, Purpose purpose, long version, List<String> segments) {
    if (version < 1 || version > MAX_VERSION) {
      throw new GuardianException("INVALID_VERSION");
    }
    for (String s : segments) {
      validateSegment(s);
    }
    byte[] prk = prk(root);
    byte[] info =
        Lp.builder()
            .raw("gkd1")
            .lp("purpose")
            .lp(purpose.wire())
            .lp(Long.toString(version))
            .build();
    byte[] key = Hkdf.expand(prk, info, 32);
    Bytes.wipe(prk);
    for (String s : segments) {
      byte[] next = child(key, s);
      Bytes.wipe(key);
      key = next;
    }
    return key;
  }

  /**
   * {@code child(K, seg)}: delegación de subárbol.
   *
   * @param key clave padre
   * @param segment segmento {@code tipo:valor}
   * @return clave hija de 32 bytes
   */
  public static byte[] child(byte[] key, String segment) {
    validateSegment(segment);
    byte[] info = Lp.builder().raw("gkd1").lp("child").lp(segment).build();
    return Hkdf.expand(key, info, 32);
  }

  /**
   * Valida un segmento según GKD-1 §3.3.
   *
   * @param segment segmento
   * @throws GuardianException {@code INVALID_SEGMENT}
   */
  public static void validateSegment(String segment) {
    int colon = segment.indexOf(':');
    if (colon < 1 || colon == segment.length() - 1) {
      throw new GuardianException("INVALID_SEGMENT");
    }
    if (!SEGMENT_TYPE.matcher(segment.substring(0, colon)).matches()) {
      throw new GuardianException("INVALID_SEGMENT");
    }
    if (hasControl(segment) || segment.getBytes(StandardCharsets.UTF_8).length > 255) {
      throw new GuardianException("INVALID_SEGMENT");
    }
  }

  /**
   * Indica si el texto contiene caracteres de control Unicode (categoría Cc).
   *
   * @param text texto
   * @return {@code true} si hay alguno
   */
  public static boolean hasControl(String text) {
    for (int i = 0; i < text.length(); i++) {
      if (Character.getType(text.charAt(i)) == Character.CONTROL) {
        return true;
      }
    }
    return false;
  }
}
