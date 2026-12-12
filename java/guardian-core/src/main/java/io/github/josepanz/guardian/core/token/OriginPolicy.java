package io.github.josepanz.guardian.core.token;

import io.github.josepanz.guardian.core.GuardianException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * Allowlist de orígenes por cliente para CSRF ({@code Origin}/{@code Sec-Fetch-Site}) y CORS.
 * Comparación exacta (esquema, host y puerto); sin comodines; el origen nunca se refleja si no está
 * registrado.
 */
public final class OriginPolicy {

  private static final Pattern ORIGIN =
      Pattern.compile(
          "https?://([A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?|\\[[0-9A-Fa-f:.]+\\])(:[0-9]{1,5})?");

  private final List<String> allowed;

  /**
   * Crea la política.
   *
   * @param allowed orígenes {@code https?://host[:puerto]} sin path ni comodín
   * @throws GuardianException {@code BAD_ORIGIN_CONFIG} si alguno no cumple
   */
  public OriginPolicy(List<String> allowed) {
    for (String o : allowed) {
      if (!ORIGIN.matcher(o).matches()) {
        throw new GuardianException("BAD_ORIGIN_CONFIG");
      }
    }
    this.allowed = Collections.unmodifiableList(new ArrayList<String>(allowed));
  }

  /**
   * Chequeo de CSRF para un método no seguro autenticado por cookie.
   *
   * @param origin header {@code Origin} o {@code null}
   * @param secFetchSite header {@code Sec-Fetch-Site} o {@code null}
   * @throws GuardianException {@code ORIGIN_DENIED} u {@code ORIGIN_MISSING}
   */
  public void checkRequest(String origin, String secFetchSite) {
    if (origin != null) {
      if (!allowed.contains(origin)) {
        throw new GuardianException("ORIGIN_DENIED");
      }
      return;
    }
    if (!"same-origin".equals(secFetchSite)) {
      throw new GuardianException("ORIGIN_MISSING");
    }
  }

  /**
   * Headers CORS de la respuesta para un origen.
   *
   * @param origin header {@code Origin} o {@code null}
   * @return con origen permitido: allow-origin, allow-credentials y {@code Vary}; si no, solo
   *     {@code Vary}
   */
  public Map<String, String> corsHeaders(String origin) {
    Map<String, String> out = new LinkedHashMap<String, String>();
    if (origin != null && allowed.contains(origin)) {
      out.put("Access-Control-Allow-Origin", origin);
      out.put("Access-Control-Allow-Credentials", "true");
    }
    out.put("Vary", "Origin");
    return out;
  }
}
