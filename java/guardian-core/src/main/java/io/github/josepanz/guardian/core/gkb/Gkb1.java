package io.github.josepanz.guardian.core.gkb;

import io.github.josepanz.guardian.core.GuardianException;
import io.github.josepanz.guardian.core.audit.AuditSink;
import io.github.josepanz.guardian.core.codec.B64u;
import io.github.josepanz.guardian.core.codec.Hex;
import io.github.josepanz.guardian.core.crypto.AesGcm;
import io.github.josepanz.guardian.core.crypto.Bytes;
import io.github.josepanz.guardian.core.crypto.Hmac;
import io.github.josepanz.guardian.core.gkd.Keyring;
import io.github.josepanz.guardian.core.gkd.Purpose;
import java.nio.charset.StandardCharsets;
import java.util.Map;

/**
 * GKB-1: key block con atributos ligados (header como AAD), KCV y huella. Funciones puras
 * (utility). El IV sale de {@code SecureRandom}; la variante con IV es solo para vectores. El
 * enforcement lo centraliza {@link UnwrappedKey}.
 */
public final class Gkb1 {

  private static final byte[] KCV_LABEL = "gkb1-kcv".getBytes(StandardCharsets.US_ASCII);

  private Gkb1() {}

  /**
   * Envuelve una clave (la versión del header debe estar {@code active}).
   *
   * @param keyring master keys
   * @param header header ya validado
   * @param key material de la clave
   * @return bloque {@code gkb1.<header>.<iv>.<ct>}
   */
  public static String wrap(Keyring keyring, KeyHeader header, byte[] key) {
    return wrap(keyring, header, key, AesGcm.randomIv());
  }

  /** Variante con IV inyectado: solo para vectores de prueba. */
  static String wrap(Keyring keyring, KeyHeader header, byte[] key, byte[] iv) {
    keyring.stateOf(header.version()).requireIssue();
    header.algorithm().checkLength(key.length);
    if (iv.length != AesGcm.IV_LENGTH) {
      throw new GuardianException("BAD_IV");
    }
    byte[] kbpk = keyring.deriveForIssue(Purpose.KEK, header.version(), "ctx:gkb1");
    byte[] aad = header.encode();
    try {
      byte[] ct = AesGcm.encrypt(kbpk, iv, aad, key);
      return "gkb1." + B64u.encode(aad) + "." + B64u.encode(iv) + "." + B64u.encode(ct);
    } finally {
      Bytes.wipe(kbpk);
    }
  }

  /**
   * Desenvuelve un bloque sin auditoría de denegaciones (herramientas y pruebas).
   *
   * @param keyring master keys
   * @param block bloque
   * @return clave con su header
   */
  public static UnwrappedKey unwrap(Keyring keyring, String block) {
    return unwrap(keyring, block, AuditSink.NOOP, "unknown");
  }

  /**
   * Desenvuelve un bloque.
   *
   * @param keyring master keys
   * @param block bloque
   * @param sink destino de la auditoría de usos denegados y exportaciones
   * @param actor quién desenvuelve
   * @return clave con su header
   * @throws GuardianException {@code BAD_FORMAT}, {@code BAD_HEADER}, atributos inválidos, {@code
   *     UNKNOWN_VERSION}, {@code VERSION_RETIRED}, {@code DECRYPT_FAILED} o {@code
   *     INVALID_KEY_LENGTH}
   */
  public static UnwrappedKey unwrap(Keyring keyring, String block, AuditSink sink, String actor) {
    String[] parts = block.split("\\.", -1);
    if (parts.length != 4 || !"gkb1".equals(parts[0])) {
      throw new GuardianException("BAD_FORMAT");
    }
    byte[] aad;
    byte[] iv;
    byte[] ct;
    try {
      aad = B64u.decode(parts[1]);
      iv = B64u.decode(parts[2]);
      ct = B64u.decode(parts[3]);
    } catch (GuardianException e) {
      throw new GuardianException("BAD_FORMAT");
    }
    KeyHeader header = KeyHeader.decode(aad);
    if (iv.length != AesGcm.IV_LENGTH || ct.length < AesGcm.TAG_LENGTH + 1) {
      throw new GuardianException("BAD_FORMAT");
    }
    keyring.stateOf(header.version()).requireValidate();
    byte[] kbpk = keyring.deriveForValidation(Purpose.KEK, header.version(), "ctx:gkb1");
    byte[] key;
    try {
      key = AesGcm.decrypt(kbpk, iv, aad, ct);
    } finally {
      Bytes.wipe(kbpk);
    }
    try {
      header.algorithm().checkLength(key.length);
    } catch (GuardianException e) {
      Bytes.wipe(key);
      throw e;
    }
    return new UnwrappedKey(header, key, kcv(key), sink, actor);
  }

  /**
   * Enforcement del header (GKB-1 §4), en el orden normativo.
   *
   * @param header header autenticado
   * @param operation nombre de la operación ({@code sign}, {@code mac-verify}, {@code export}, ...)
   * @param now instante actual en segundos Unix
   * @param destinationTrusted si el destino de un {@code export} es de confianza
   * @throws GuardianException {@code EXPIRED}, {@code EXPORT_DENIED}, {@code INVALID_OPERATION},
   *     {@code USAGE_VIOLATION} o {@code MODE_VIOLATION}
   */
  public static void checkUse(
      KeyHeader header, String operation, long now, boolean destinationTrusted) {
    Long notAfter = header.notAfterEpoch();
    if (notAfter != null && now > notAfter) {
      throw new GuardianException("EXPIRED");
    }
    if ("export".equals(operation)) {
      checkUse(header, KeyOperation.EXPORT, now, destinationTrusted);
      return;
    }
    checkUse(header, KeyOperation.parse(operation), now, destinationTrusted);
  }

  /**
   * Enforcement del header con la operación ya tipada.
   *
   * @param header header autenticado
   * @param operation operación
   * @param now instante actual en segundos Unix
   * @param destinationTrusted si el destino de un {@code export} es de confianza
   */
  public static void checkUse(
      KeyHeader header, KeyOperation operation, long now, boolean destinationTrusted) {
    Long notAfter = header.notAfterEpoch();
    if (notAfter != null && now > notAfter) {
      throw new GuardianException("EXPIRED");
    }
    if (operation == KeyOperation.EXPORT) {
      boolean allowed =
          header.exportability() == Exportability.ANY
              || (header.exportability() == Exportability.TRUSTED && destinationTrusted);
      if (!allowed) {
        throw new GuardianException("EXPORT_DENIED");
      }
      return;
    }
    if (operation.usage() != header.usage()) {
      throw new GuardianException("USAGE_VIOLATION");
    }
    if ((operation.isGenerating() && header.mode() == KeyMode.VERIFY_ONLY)
        || (!operation.isGenerating() && header.mode() == KeyMode.GENERATE_ONLY)) {
      throw new GuardianException("MODE_VIOLATION");
    }
  }

  /**
   * KCV: los 6 primeros caracteres hex de {@code HMAC-SHA256(key, "gkb1-kcv")}.
   *
   * @param key clave simétrica
   * @return 6 caracteres hex minúscula
   */
  public static String kcv(byte[] key) {
    byte[] mac = Hmac.sha256(key, KCV_LABEL);
    try {
      return Hex.encode(mac).substring(0, 6);
    } finally {
      Bytes.wipe(mac);
    }
  }

  /**
   * Huella JWK de RFC 7638 para EC P-256 y Ed25519.
   *
   * @param jwk miembros del JWK ({@code kty}, {@code crv}, {@code x}, {@code y})
   * @return SHA-256 de la JSON canónica, en b64u
   * @throws GuardianException {@code UNSUPPORTED_KEY}
   */
  public static String thumbprint(Map<String, ?> jwk) {
    return B64u.encode(Hmac.digest(canonicalJwk(jwk).getBytes(StandardCharsets.UTF_8)));
  }

  /**
   * JSON canónica de los miembros requeridos, en orden lexicográfico y sin espacios.
   *
   * @param jwk miembros del JWK
   * @return JSON canónica
   * @throws GuardianException {@code UNSUPPORTED_KEY}
   */
  public static String canonicalJwk(Map<String, ?> jwk) {
    String kty = text(jwk.get("kty"));
    String crv = text(jwk.get("crv"));
    if ("EC".equals(kty) && "P-256".equals(crv)) {
      return "{\"crv\":\"P-256\",\"kty\":\"EC\",\"x\":\""
          + text(jwk.get("x"))
          + "\",\"y\":\""
          + text(jwk.get("y"))
          + "\"}";
    }
    if ("OKP".equals(kty) && "Ed25519".equals(crv)) {
      return "{\"crv\":\"Ed25519\",\"kty\":\"OKP\",\"x\":\"" + text(jwk.get("x")) + "\"}";
    }
    throw new GuardianException("UNSUPPORTED_KEY");
  }

  private static String text(Object o) {
    if (!(o instanceof String)
        || ((String) o).indexOf('"') >= 0
        || ((String) o).indexOf('\\') >= 0) {
      throw new GuardianException("UNSUPPORTED_KEY");
    }
    return (String) o;
  }
}
