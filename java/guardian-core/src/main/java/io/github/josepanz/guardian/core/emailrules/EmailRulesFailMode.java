package io.github.josepanz.guardian.core.emailrules;

/** Qué hacer si el servicio no responde y no hay una decisión en caché. */
public enum EmailRulesFailMode {
  /** Bloquea (default: fallo cerrado). */
  CLOSED,
  /** Permite. */
  OPEN;

  /**
   * Interpreta un valor de configuración (sin distinguir mayúsculas).
   *
   * @param text {@code closed} u {@code open}
   * @return el modo
   * @throws IllegalArgumentException si no es ninguno
   */
  public static EmailRulesFailMode parse(String text) {
    return valueOf(text.trim().toUpperCase(java.util.Locale.ROOT));
  }
}
