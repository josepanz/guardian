package io.github.josepanz.guardian.core.emailrules;

import io.github.josepanz.guardian.core.GuardianException;

/**
 * El email no está permitido. Genérica a propósito: no dice qué regla ni por qué, así que se puede
 * mostrar tal cual (HTTP 422).
 */
public final class EmailNotAllowedException extends GuardianException {

  private static final long serialVersionUID = 1L;

  /** Crea la excepción. */
  public EmailNotAllowedException() {
    super("EMAIL_NOT_ALLOWED");
  }

  /**
   * Estado HTTP sugerido.
   *
   * @return 422
   */
  public int status() {
    return 422;
  }
}
