package io.github.josepanz.guardian.core.token;

import io.github.josepanz.guardian.core.GuardianException;
import java.util.regex.Pattern;

/**
 * Serialización exacta de las cookies del patrón BFF: acceso {@code __Host-gdn_at} (Path=/) y
 * refresh {@code __Secure-gdn_rt} (Path=/oauth2/token). Atributos fijos y en orden; {@code
 * SameSite=None} se rechaza.
 */
public final class Cookies {

  private static final Pattern VALUE = Pattern.compile("[A-Za-z0-9._~-]*");

  /** Tipo de cookie. */
  public enum Kind {
    /** Token de acceso. */
    ACCESS("__Host-gdn_at", "/"),
    /** Token de refresh. */
    REFRESH("__Secure-gdn_rt", "/oauth2/token");

    private final String cookieName;
    private final String path;

    Kind(String cookieName, String path) {
      this.cookieName = cookieName;
      this.path = path;
    }
  }

  private Cookies() {}

  /**
   * Arma el {@code Set-Cookie}.
   *
   * @param kind tipo de cookie
   * @param value valor {@code [A-Za-z0-9._~-]*}; vacío solo con {@code maxAge == 0} (borrado)
   * @param maxAge segundos
   * @param sameSite {@code Strict} (default si es {@code null}) o {@code Lax}
   * @return valor del header
   * @throws GuardianException {@code INVALID_PARAMS} o {@code INVALID_COOKIE_VALUE}
   */
  public static String setCookie(Kind kind, String value, long maxAge, String sameSite) {
    String ss = sameSite == null ? "Strict" : sameSite;
    if (!"Strict".equals(ss) && !"Lax".equals(ss)) {
      throw new GuardianException("INVALID_PARAMS", "SameSite debe ser Strict o Lax");
    }
    if (maxAge < 0) {
      throw new GuardianException("INVALID_PARAMS", "Max-Age negativo");
    }
    if (!VALUE.matcher(value).matches() || (value.isEmpty() && maxAge != 0)) {
      throw new GuardianException("INVALID_COOKIE_VALUE");
    }
    return kind.cookieName
        + "="
        + value
        + "; Path="
        + kind.path
        + "; Max-Age="
        + maxAge
        + "; Secure; HttpOnly; SameSite="
        + ss;
  }
}
