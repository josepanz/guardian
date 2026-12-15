package io.github.josepanz.guardian.core.mode;

import java.util.Locale;

/**
 * Modo de aplicación de la verificación de credenciales y tokens, del captcha y de las reglas de
 * email. Permite una migración progresiva {@code OFF → SHADOW → ENFORCE}. Mismos nombres y
 * semántica que {@code EmailRulesMode}.
 */
public enum GuardianMode {
  /** No verifica ni expone principal: la request pasa. */
  OFF,
  /**
   * Verifica y registra el resultado, pero NUNCA rechaza. Si la verificación pasó expone el
   * principal; si falló, la request sigue sin principal.
   */
  SHADOW,
  /** Comportamiento por defecto: lo que no pasa se rechaza. */
  ENFORCE;

  /**
   * Interpreta un valor de configuración (sin distinguir mayúsculas).
   *
   * @param text {@code off}, {@code shadow}, {@code enforce}; {@code null} o vacío = {@code
   *     enforce}
   * @return el modo
   * @throws IllegalArgumentException {@code GUARDIAN_MODE_INVALID} si no es ninguno (fallo cerrado
   *     al arrancar)
   */
  public static GuardianMode parse(String text) {
    if (text == null || text.trim().isEmpty()) {
      return ENFORCE;
    }
    try {
      return valueOf(text.trim().toUpperCase(Locale.ROOT));
    } catch (IllegalArgumentException e) {
      throw new IllegalArgumentException("GUARDIAN_MODE_INVALID");
    }
  }
}
