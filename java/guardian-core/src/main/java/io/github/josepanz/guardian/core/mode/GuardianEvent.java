package io.github.josepanz.guardian.core.mode;

import io.github.josepanz.guardian.core.json.Json;

/**
 * Evento de {@code SHADOW}: qué comprobación se evaluó y con qué resultado. Nunca lleva secretos ni
 * tokens: solo comprobación, motivo, ruta y, si se conocen, tipo de credencial y {@code clientId}.
 * Inmutable.
 */
public final class GuardianEvent {

  /** Comprobación que originó el evento. */
  public enum Check {
    /** Verificación de credencial/token y autorización (scopes, permisos, step-up). */
    ACCESS("access"),
    /** Lista de clientes permitidos de la ruta. */
    ALLOWED_CLIENTS("allowed-clients"),
    /** Captcha. */
    CAPTCHA("captcha");

    private final String label;

    Check(String label) {
      this.label = label;
    }

    /**
     * Nombre estable (mismo que en las librerías Node).
     *
     * @return etiqueta
     */
    public String label() {
      return label;
    }
  }

  private final Check check;
  private final boolean denied;
  private final String reason;
  private final int status;
  private final String route;
  private final String credentialType;
  private final String clientId;

  private GuardianEvent(
      Check check,
      boolean denied,
      String reason,
      int status,
      String route,
      String credentialType,
      String clientId) {
    this.check = check;
    this.denied = denied;
    this.reason = reason;
    this.status = status;
    this.route = route == null ? "" : route;
    this.credentialType = credentialType;
    this.clientId = clientId;
  }

  /**
   * Habría pasado.
   *
   * @param check comprobación
   * @param route {@code METHOD /ruta} sin query
   * @param credentialType tipo de credencial o {@code null}
   * @param clientId cliente o {@code null}
   * @return evento
   */
  public static GuardianEvent allow(
      Check check, String route, String credentialType, String clientId) {
    return new GuardianEvent(check, false, null, 0, route, credentialType, clientId);
  }

  /**
   * Habría sido rechazada (en {@code SHADOW} igual pasó).
   *
   * @param check comprobación
   * @param reason código estable del motivo (nunca un mensaje)
   * @param status estado HTTP que habría devuelto {@code ENFORCE}
   * @param route {@code METHOD /ruta} sin query
   * @param credentialType tipo de credencial o {@code null}
   * @param clientId cliente o {@code null}
   * @return evento
   */
  public static GuardianEvent deny(
      Check check,
      String reason,
      int status,
      String route,
      String credentialType,
      String clientId) {
    return new GuardianEvent(check, true, reason, status, route, credentialType, clientId);
  }

  /**
   * Comprobación.
   *
   * @return check
   */
  public Check check() {
    return check;
  }

  /**
   * Si habría sido rechazada.
   *
   * @return {@code true} para un rechazo simulado
   */
  public boolean denied() {
    return denied;
  }

  /**
   * Motivo.
   *
   * @return código o {@code null} si pasó
   */
  public String reason() {
    return reason;
  }

  /**
   * Estado HTTP que habría devuelto {@code ENFORCE}.
   *
   * @return estado o 0 si pasó
   */
  public int status() {
    return status;
  }

  /**
   * Ruta.
   *
   * @return {@code METHOD /ruta}
   */
  public String route() {
    return route;
  }

  /**
   * Tipo de credencial.
   *
   * @return tipo o {@code null}
   */
  public String credentialType() {
    return credentialType;
  }

  /**
   * Cliente.
   *
   * @return client id o {@code null}
   */
  public String clientId() {
    return clientId;
  }

  /**
   * Una línea JSON (mismos campos que las librerías Node).
   *
   * @return JSON
   */
  public String toJson() {
    StringBuilder sb = new StringBuilder("{\"source\":\"guardian\",\"event\":\"shadow\"");
    sb.append(",\"check\":").append(Json.quote(check.label()));
    sb.append(",\"result\":\"").append(denied ? "deny" : "allow").append('"');
    if (reason != null) {
      sb.append(",\"reason\":").append(Json.quote(reason));
    }
    if (status != 0) {
      sb.append(",\"status\":").append(status);
    }
    sb.append(",\"route\":").append(Json.quote(route));
    if (credentialType != null) {
      sb.append(",\"credentialType\":").append(Json.quote(credentialType));
    }
    if (clientId != null) {
      sb.append(",\"clientId\":").append(Json.quote(clientId));
    }
    return sb.append('}').toString();
  }

  @Override
  public String toString() {
    return toJson();
  }
}
