package io.github.josepanz.guardian.core.emailrules;

/** Qué hace la aplicación con la decisión del servicio de reglas de email. */
public enum EmailRulesMode {
  /** No consulta: siempre permite. */
  OFF,
  /** Consulta y registra, pero nunca bloquea (ni siquiera ante una falla del servicio). */
  SHADOW,
  /** Aplica la decisión. */
  ENFORCE;

  /**
   * Interpreta un valor de configuración (sin distinguir mayúsculas).
   *
   * @param text {@code off}, {@code shadow} o {@code enforce}
   * @return el modo
   * @throws IllegalArgumentException si no es ninguno
   */
  public static EmailRulesMode parse(String text) {
    return valueOf(text.trim().toUpperCase(java.util.Locale.ROOT));
  }
}
