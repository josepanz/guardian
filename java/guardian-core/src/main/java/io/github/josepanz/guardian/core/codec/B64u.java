package io.github.josepanz.guardian.core.codec;

import io.github.josepanz.guardian.core.GuardianException;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Base64;

/**
 * base64url sin padding con decodificador estricto (solo alfabeto URL, sin {@code =}, forma
 * canónica).
 */
public final class B64u {

  private B64u() {}

  /**
   * Codifica a base64url sin padding.
   *
   * @param data bytes
   * @return texto b64u
   */
  public static String encode(byte[] data) {
    return Base64.getUrlEncoder().withoutPadding().encodeToString(data);
  }

  /**
   * Decodifica estrictamente; rechaza {@code =}, otros alfabetos y formas no canónicas.
   *
   * @param text texto b64u
   * @return bytes
   * @throws GuardianException {@code BAD_ENCODING} si no cumple
   */
  public static byte[] decode(String text) {
    return decode(text.getBytes(StandardCharsets.UTF_8));
  }

  /**
   * Decodifica estrictamente desde bytes ASCII (evita pasar por {@code String} para valores
   * secretos).
   *
   * @param ascii texto b64u en ASCII
   * @return bytes
   * @throws GuardianException {@code BAD_ENCODING} si no cumple
   */
  public static byte[] decode(byte[] ascii) {
    int n = ascii.length;
    if (n % 4 == 1) {
      throw new GuardianException("BAD_ENCODING", "largo inválido");
    }
    for (int i = 0; i < n; i++) {
      int c = ascii[i];
      boolean ok =
          (c >= 'A' && c <= 'Z')
              || (c >= 'a' && c <= 'z')
              || (c >= '0' && c <= '9')
              || c == '-'
              || c == '_';
      if (!ok) {
        throw new GuardianException("BAD_ENCODING", "carácter fuera del alfabeto");
      }
    }
    byte[] out;
    try {
      out = Base64.getUrlDecoder().decode(ascii);
    } catch (IllegalArgumentException e) {
      throw new GuardianException("BAD_ENCODING", "base64url inválido");
    }
    // Forma canónica: re-codificar debe devolver el mismo texto (bits sobrantes en cero).
    if (!Arrays.equals(Base64.getUrlEncoder().withoutPadding().encode(out), ascii)) {
      Arrays.fill(out, (byte) 0);
      throw new GuardianException("BAD_ENCODING", "forma no canónica");
    }
    return out;
  }

  /**
   * Decodifica y exige un largo exacto.
   *
   * @param text texto b64u
   * @param length largo esperado en bytes
   * @param code código de error si el largo no coincide
   * @return bytes
   */
  public static byte[] decodeExact(String text, int length, String code) {
    byte[] out = decode(text);
    if (out.length != length) {
      Arrays.fill(out, (byte) 0);
      throw new GuardianException(code, "largo inesperado");
    }
    return out;
  }
}
