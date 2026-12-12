package io.github.josepanz.guardian.core.gkd;

import io.github.josepanz.guardian.core.GuardianException;

/**
 * Propósitos cerrados de GKD-1 (lista idéntica en Node y Java). Un propósito nuevo exige spec y
 * vectores.
 */
public enum Purpose {
  /** Claves de cifrado de claves (GEE-1, GKB-1). */
  KEK("kek"),
  /** Claves de API derivadas (GAK-1). */
  APIKEY("apikey"),
  /** Pepper del modo importado (GAK-1). */
  APIKEY_LOOKUP("apikey-lookup"),
  /** Hash de refresh tokens. */
  REFRESH("refresh"),
  /** Tokens de captcha (GCT-1). */
  CAPTCHA("captcha"),
  /** CSRF de doble envío. */
  CSRF("csrf"),
  /** OTP por email y SMS. */
  OTP("otp"),
  /** Firma de webhooks (GRS-1). */
  WEBHOOK("webhook"),
  /** Sesiones. */
  SESSION("session"),
  /** Cadena de auditoría. */
  AUDIT_CHAIN("audit-chain");

  private final String wire;

  Purpose(String wire) {
    this.wire = wire;
  }

  /**
   * Nombre en el formato de la spec.
   *
   * @return nombre textual, p. ej. {@code apikey-lookup}
   */
  public String wire() {
    return wire;
  }

  /**
   * Parsea un propósito.
   *
   * @param text nombre de la spec
   * @return el propósito
   * @throws GuardianException {@code UNKNOWN_PURPOSE} si no pertenece a la lista cerrada
   */
  public static Purpose parse(String text) {
    for (Purpose p : values()) {
      if (p.wire.equals(text)) {
        return p;
      }
    }
    throw new GuardianException("UNKNOWN_PURPOSE");
  }
}
