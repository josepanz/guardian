package io.github.josepanz.guardian.core.audit;

/**
 * Evento de auditoría de una operación con claves (generate, import, export, rotate, destroy,
 * denegaciones).
 */
public final class AuditEvent {

  private final String action;
  private final String actor;
  private final String kid;
  private final String kcv;
  private final String reason;

  /**
   * Crea el evento. Nunca debe incluir material de claves.
   *
   * @param action acción ({@code generate}, {@code import}, {@code export}, {@code rotate}, {@code
   *     destroy}, ...)
   * @param actor quién la ejecuta
   * @param kid identificador de la clave, o {@code null}
   * @param kcv KCV de la clave, o {@code null}
   * @param reason motivo o código de error
   */
  public AuditEvent(String action, String actor, String kid, String kcv, String reason) {
    this.action = action;
    this.actor = actor;
    this.kid = kid;
    this.kcv = kcv;
    this.reason = reason;
  }

  /**
   * Acción.
   *
   * @return nombre de la acción
   */
  public String action() {
    return action;
  }

  /**
   * Actor.
   *
   * @return quién la ejecutó
   */
  public String actor() {
    return actor;
  }

  /**
   * Identificador de la clave.
   *
   * @return kid o {@code null}
   */
  public String kid() {
    return kid;
  }

  /**
   * KCV.
   *
   * @return KCV o {@code null}
   */
  public String kcv() {
    return kcv;
  }

  /**
   * Motivo.
   *
   * @return motivo o código de error
   */
  public String reason() {
    return reason;
  }

  @Override
  public String toString() {
    return "AuditEvent[action="
        + action
        + ", actor="
        + actor
        + ", kid="
        + kid
        + ", kcv="
        + kcv
        + ", reason="
        + reason
        + "]";
  }
}
