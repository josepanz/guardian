package io.github.josepanz.guardian.core.gee;

import io.github.josepanz.guardian.core.GuardianException;
import io.github.josepanz.guardian.core.codec.B64u;
import io.github.josepanz.guardian.core.codec.Lp;
import io.github.josepanz.guardian.core.crypto.AesGcm;
import io.github.josepanz.guardian.core.crypto.Bytes;
import io.github.josepanz.guardian.core.gkd.Gkd1;
import io.github.josepanz.guardian.core.gkd.Keyring;
import io.github.josepanz.guardian.core.gkd.Purpose;
import java.nio.charset.StandardCharsets;
import java.util.regex.Pattern;

/**
 * GEE-1: cifrado en reposo con contexto. El AAD liga el blob a versión, columna y fila. Funciones
 * puras (utility); el IV siempre sale de {@code SecureRandom}, la variante con IV es solo para
 * vectores.
 */
public final class Gee1 {

  private static final Pattern VERSION = Pattern.compile("[1-9][0-9]{0,9}");

  private Gee1() {}

  /**
   * Cifra con la versión indicada (debe estar {@code active}).
   *
   * @param keyring master keys
   * @param version versión
   * @param context {@code <tabla>.<columna>}
   * @param recordId identificador estable de la fila
   * @param plaintext texto plano
   * @return blob {@code gee1.v.iv.ct}
   */
  public static String encrypt(
      Keyring keyring, long version, String context, String recordId, byte[] plaintext) {
    return encrypt(keyring, version, context, recordId, plaintext, AesGcm.randomIv());
  }

  /** Variante con IV inyectado: solo para vectores de prueba. */
  static String encrypt(
      Keyring keyring, long version, String context, String recordId, byte[] plaintext, byte[] iv) {
    keyring.stateOf(version).requireIssue();
    checkContext(context);
    checkRecordId(recordId);
    if (iv.length != AesGcm.IV_LENGTH) {
      throw new GuardianException("BAD_IV");
    }
    byte[] kek = keyring.deriveForIssue(Purpose.KEK, version, "ctx:" + context);
    byte[] aad = aad(version, context, recordId);
    try {
      byte[] ct = AesGcm.encrypt(kek, iv, aad, plaintext);
      return "gee1." + version + "." + B64u.encode(iv) + "." + B64u.encode(ct);
    } finally {
      Bytes.wipe(kek);
    }
  }

  /**
   * Descifra. {@code context} y {@code recordId} son los que espera el llamador, no salen del blob.
   *
   * @param keyring master keys
   * @param blob blob {@code gee1.v.iv.ct}
   * @param context contexto esperado
   * @param recordId fila esperada
   * @return texto plano (el llamador debe borrarlo)
   * @throws GuardianException {@code BAD_FORMAT}, {@code UNKNOWN_VERSION}, {@code VERSION_RETIRED}
   *     o {@code DECRYPT_FAILED}
   */
  public static byte[] decrypt(Keyring keyring, String blob, String context, String recordId) {
    String[] parts = blob.split("\\.", -1);
    if (parts.length != 4 || !"gee1".equals(parts[0]) || !VERSION.matcher(parts[1]).matches()) {
      throw new GuardianException("BAD_FORMAT");
    }
    long version = Long.parseLong(parts[1]);
    if (version > Gkd1.MAX_VERSION) {
      throw new GuardianException("BAD_FORMAT");
    }
    keyring.stateOf(version).requireValidate();
    byte[] iv;
    byte[] ct;
    try {
      iv = B64u.decode(parts[2]);
      ct = B64u.decode(parts[3]);
    } catch (GuardianException e) {
      throw new GuardianException("BAD_FORMAT");
    }
    if (iv.length != AesGcm.IV_LENGTH || ct.length < AesGcm.TAG_LENGTH) {
      throw new GuardianException("BAD_FORMAT");
    }
    checkContext(context);
    checkRecordId(recordId);
    byte[] kek = keyring.deriveForValidation(Purpose.KEK, version, "ctx:" + context);
    try {
      return AesGcm.decrypt(kek, iv, aad(version, context, recordId), ct);
    } finally {
      Bytes.wipe(kek);
    }
  }

  private static byte[] aad(long version, String context, String recordId) {
    return Lp.builder().raw("gee1").lp(Long.toString(version)).lp(context).lp(recordId).build();
  }

  private static void checkContext(String context) {
    if (context.isEmpty()
        || Gkd1.hasControl(context)
        || ("ctx:" + context).getBytes(StandardCharsets.UTF_8).length > 255) {
      throw new GuardianException("INVALID_CONTEXT");
    }
  }

  private static void checkRecordId(String recordId) {
    if (recordId.isEmpty()
        || Gkd1.hasControl(recordId)
        || recordId.getBytes(StandardCharsets.UTF_8).length > 255) {
      throw new GuardianException("INVALID_RECORD_ID");
    }
  }
}
