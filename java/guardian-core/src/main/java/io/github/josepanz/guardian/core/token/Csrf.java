package io.github.josepanz.guardian.core.token;

import io.github.josepanz.guardian.core.GuardianException;
import io.github.josepanz.guardian.core.codec.B64u;
import io.github.josepanz.guardian.core.codec.Lp;
import io.github.josepanz.guardian.core.crypto.Bytes;
import io.github.josepanz.guardian.core.crypto.Hmac;
import io.github.josepanz.guardian.core.gkd.Keyring;
import io.github.josepanz.guardian.core.gkd.Purpose;
import java.security.SecureRandom;

/**
 * CSRF de doble envío firmado: {@code b64u(rand16).b64u(HMAC(SK("csrf", v, []), LP(sid) ||
 * rand16))}, ligado a la sesión. El token no lleva versión: se prueba con cada versión no retirada.
 */
public final class Csrf {

  private static final SecureRandom RANDOM = new SecureRandom();

  private Csrf() {}

  /**
   * Emite un token para la sesión.
   *
   * @param keyring master keys; la versión debe estar {@code active}
   * @param version versión
   * @param sid id de sesión
   * @return token para el header {@code X-CSRF-Token}
   */
  public static String issue(Keyring keyring, long version, String sid) {
    byte[] rand = new byte[16];
    RANDOM.nextBytes(rand);
    return issue(keyring, version, sid, rand);
  }

  /** Variante con aleatorio inyectado: solo para vectores de prueba. */
  static String issue(Keyring keyring, long version, String sid, byte[] rand) {
    if (rand.length != 16) {
      throw new GuardianException("INVALID_PARAMS");
    }
    byte[] key = keyring.deriveForIssue(Purpose.CSRF, version);
    try {
      return B64u.encode(rand) + "." + B64u.encode(mac(key, sid, rand));
    } finally {
      Bytes.wipe(key);
    }
  }

  /**
   * Verifica un token contra la sesión.
   *
   * @param keyring master keys
   * @param token valor del header
   * @param sid id de sesión
   * @throws GuardianException {@code BAD_FORMAT} o {@code INVALID_CSRF}
   */
  public static void verify(Keyring keyring, String token, String sid) {
    String[] parts = token.split("\\.", -1);
    if (parts.length != 2) {
      throw new GuardianException("BAD_FORMAT");
    }
    byte[] rand;
    byte[] mac;
    try {
      rand = B64u.decodeExact(parts[0], 16, "BAD_FORMAT");
      mac = B64u.decodeExact(parts[1], 32, "BAD_FORMAT");
    } catch (GuardianException e) {
      throw new GuardianException("BAD_FORMAT");
    }
    boolean ok = false;
    for (Long v : keyring.validationVersions()) {
      byte[] key = keyring.deriveForValidation(Purpose.CSRF, v);
      // Se prueban todas las versiones sin cortar para no filtrar cuál coincidió.
      ok |= Bytes.constantTimeEquals(mac(key, sid, rand), mac);
      Bytes.wipe(key);
    }
    if (!ok) {
      throw new GuardianException("INVALID_CSRF");
    }
  }

  private static byte[] mac(byte[] key, String sid, byte[] rand) {
    return Hmac.sha256(key, Lp.builder().lp(sid).raw(rand).build());
  }
}
