package io.github.josepanz.guardian.core.gct;

/**
 * Registro de canjes ({@code captcha_redemption}). La implementación MUST insertar de forma atómica
 * con unicidad por {@code cid}; si el store no está disponible lanza {@link
 * io.github.josepanz.guardian.core.GuardianException} y el canje falla cerrado.
 */
public interface RedemptionStore {

  /**
   * Intenta registrar el canje.
   *
   * @param cid id del desafío
   * @param expiresAt expiración del token (se conserva al menos hasta entonces)
   * @return {@code true} si era nuevo; {@code false} si ya estaba canjeado
   */
  boolean redeem(String cid, long expiresAt);
}
