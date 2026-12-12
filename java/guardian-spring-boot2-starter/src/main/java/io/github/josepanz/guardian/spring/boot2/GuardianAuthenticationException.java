package io.github.josepanz.guardian.spring.boot2;

import org.springframework.security.core.AuthenticationException;

/**
 * Rechazo de una credencial dentro de Spring Security. Lleva el código estable del core (solo para
 * logs) y si la causa es de infraestructura, para responder 503 en lugar de 401.
 */
public class GuardianAuthenticationException extends AuthenticationException {

  private static final long serialVersionUID = 1L;

  private final String code;
  private final boolean unavailable;

  /**
   * Crea la excepción.
   *
   * @param code código del core
   * @param unavailable {@code true} si es una caída del emisor o del store de nonces
   */
  public GuardianAuthenticationException(String code, boolean unavailable) {
    super(code);
    this.code = code;
    this.unavailable = unavailable;
  }

  /**
   * Código del core.
   *
   * @return código estable
   */
  public String getCode() {
    return code;
  }

  /**
   * Indica una caída de infraestructura.
   *
   * @return {@code true} para 503
   */
  public boolean isUnavailable() {
    return unavailable;
  }
}
