package io.github.josepanz.guardian.core.captcha;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;

/**
 * Lo que se exige a una verificación además de {@code success}. Inmutable: cada {@code with...}
 * devuelve una copia.
 */
public final class CaptchaPolicy {

  private static final CaptchaPolicy NONE =
      new CaptchaPolicy(null, null, CaptchaFailMode.CLOSED, null);

  private final String expectedAction;
  private final List<String> hostnames;
  private final CaptchaFailMode failMode;
  private final String idempotencyKey;

  private CaptchaPolicy(
      String expectedAction,
      List<String> hostnames,
      CaptchaFailMode failMode,
      String idempotencyKey) {
    this.expectedAction = expectedAction;
    this.hostnames = hostnames;
    this.failMode = failMode;
    this.idempotencyKey = idempotencyKey;
  }

  /**
   * Sin exigencias: solo {@code success}, y sin respuesta no pasa.
   *
   * @return política base
   */
  public static CaptchaPolicy defaults() {
    return NONE;
  }

  /**
   * Exige una acción.
   *
   * @param action acción o {@code null} para no exigirla
   * @return copia
   */
  public CaptchaPolicy withExpectedAction(String action) {
    return new CaptchaPolicy(action, hostnames, failMode, idempotencyKey);
  }

  /**
   * Exige el hostname.
   *
   * @param allowed exactos o {@code *.dominio} (nunca el apex); {@code null} para no exigirlo; una
   *     lista vacía no acepta ninguno
   * @return copia
   */
  public CaptchaPolicy withHostnames(List<String> allowed) {
    List<String> copy =
        allowed == null ? null : Collections.unmodifiableList(new ArrayList<String>(allowed));
    return new CaptchaPolicy(expectedAction, copy, failMode, idempotencyKey);
  }

  /**
   * Comportamiento sin respuesta del servidor.
   *
   * @param mode modo ({@code null} = {@code CLOSED})
   * @return copia
   */
  public CaptchaPolicy withFailMode(CaptchaFailMode mode) {
    return new CaptchaPolicy(
        expectedAction, hostnames, mode == null ? CaptchaFailMode.CLOSED : mode, idempotencyKey);
  }

  /**
   * {@code idempotency_key} de la verificación. Repetirla devuelve el mismo éxito para el mismo
   * token: nunca tomarla de un dato que controle el cliente final.
   *
   * @param key clave o {@code null} para un UUID nuevo
   * @return copia
   */
  public CaptchaPolicy withIdempotencyKey(String key) {
    return new CaptchaPolicy(expectedAction, hostnames, failMode, key);
  }

  String idempotencyKey() {
    return idempotencyKey;
  }

  CaptchaFailMode failMode() {
    return failMode;
  }

  boolean accepts(Object action, Object hostname) {
    if (expectedAction != null && !expectedAction.equals(action)) {
      return false;
    }
    if (hostnames == null) {
      return true;
    }
    if (!(hostname instanceof String)) {
      return false;
    }
    String host = ((String) hostname).toLowerCase(Locale.ROOT);
    for (String raw : hostnames) {
      String p = raw.trim().toLowerCase(Locale.ROOT);
      boolean wildcard = p.startsWith("*.");
      if (wildcard
          ? host.endsWith(p.substring(1)) && host.length() > p.length() - 1
          : host.equals(p)) {
        return true;
      }
    }
    return false;
  }
}
