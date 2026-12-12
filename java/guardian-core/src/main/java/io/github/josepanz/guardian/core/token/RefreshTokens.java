package io.github.josepanz.guardian.core.token;

import io.github.josepanz.guardian.core.GuardianException;
import io.github.josepanz.guardian.core.codec.B64u;
import io.github.josepanz.guardian.core.codec.Lp;
import io.github.josepanz.guardian.core.crypto.Bytes;
import io.github.josepanz.guardian.core.crypto.Hmac;
import io.github.josepanz.guardian.core.gkd.Keyring;
import io.github.josepanz.guardian.core.gkd.Purpose;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;

/**
 * Refresh token opaco {@code grt1_<b64u de 32 bytes>} y su hash con clave. Nunca se guarda el
 * token: se guarda {@code b64u(HMAC-SHA256(SK("refresh", v, []), LP(token)))} junto con la versión.
 */
public final class RefreshTokens {

  private static final String PREFIX = "grt1_";
  private static final SecureRandom RANDOM = new SecureRandom();

  private RefreshTokens() {}

  /**
   * Genera un token nuevo con CSPRNG.
   *
   * @return token (el llamador debe borrarlo tras entregarlo)
   */
  public static char[] generate() {
    byte[] random = new byte[32];
    RANDOM.nextBytes(random);
    byte[] enc = Base64.getUrlEncoder().withoutPadding().encode(random);
    char[] out = new char[PREFIX.length() + enc.length];
    PREFIX.getChars(0, PREFIX.length(), out, 0);
    for (int i = 0; i < enc.length; i++) {
      out[PREFIX.length() + i] = (char) enc[i];
    }
    Bytes.wipe(random);
    Bytes.wipe(enc);
    return out;
  }

  /**
   * Hash a guardar (la versión debe estar {@code active}).
   *
   * @param keyring master keys
   * @param version versión
   * @param token token presentado o recién emitido
   * @return hash en b64u
   * @throws GuardianException {@code BAD_FORMAT} si el token no tiene el formato esperado
   */
  public static String hash(Keyring keyring, long version, char[] token) {
    return hashWith(keyring.deriveForIssue(Purpose.REFRESH, version), token);
  }

  /**
   * Hash para buscar un token presentado (la versión puede estar {@code verify-only}).
   *
   * @param keyring master keys
   * @param version versión con la que se guardó
   * @param token token presentado
   * @return hash en b64u
   */
  public static String lookupHash(Keyring keyring, long version, char[] token) {
    return hashWith(keyring.deriveForValidation(Purpose.REFRESH, version), token);
  }

  private static String hashWith(byte[] key, char[] token) {
    byte[] ascii = new byte[token.length];
    try {
      for (int i = 0; i < token.length; i++) {
        if (token[i] > 127) {
          throw new GuardianException("BAD_FORMAT");
        }
        ascii[i] = (byte) token[i];
      }
      byte[] prefix = PREFIX.getBytes(StandardCharsets.US_ASCII);
      if (ascii.length != prefix.length + 43
          || !Arrays.equals(Arrays.copyOf(ascii, prefix.length), prefix)) {
        throw new GuardianException("BAD_FORMAT");
      }
      byte[] body;
      try {
        body = B64u.decode(Arrays.copyOfRange(ascii, prefix.length, ascii.length));
      } catch (GuardianException e) {
        throw new GuardianException("BAD_FORMAT");
      }
      boolean sizeOk = body.length == 32;
      Bytes.wipe(body);
      if (!sizeOk) {
        throw new GuardianException("BAD_FORMAT");
      }
      return B64u.encode(Hmac.sha256(key, Lp.builder().lp(ascii).build()));
    } finally {
      Bytes.wipe(key);
      Bytes.wipe(ascii);
    }
  }
}
