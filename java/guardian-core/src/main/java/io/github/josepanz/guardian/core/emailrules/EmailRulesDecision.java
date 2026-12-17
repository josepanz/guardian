package io.github.josepanz.guardian.core.emailrules;

/** Resultado de evaluar un email. Inmutable. */
public final class EmailRulesDecision {

  /** De dónde salió la decisión. */
  public enum Source {
    /** Respuesta del servicio. */
    REMOTE,
    /** Caché vigente. */
    CACHE,
    /** Caché vencida servida porque el servicio falló (stale-if-error). */
    STALE,
    /** El servicio falló y no había caché: decidió el fail mode. */
    FAIL_MODE,
    /** Modo {@code off}. */
    OFF
  }

  private final boolean allow;
  private final String reason;
  private final String ruleId;
  private final int version;
  private final Source source;
  private final boolean allowed;
  private final String matchedBy;
  private final String canonicalEmail;

  EmailRulesDecision(
      boolean allow, String reason, String ruleId, int version, Source source, boolean allowed) {
    this(allow, reason, ruleId, version, source, allowed, null, null);
  }

  EmailRulesDecision(
      boolean allow,
      String reason,
      String ruleId,
      int version,
      Source source,
      boolean allowed,
      String matchedBy,
      String canonicalEmail) {
    this.allow = allow;
    this.reason = reason;
    this.ruleId = ruleId;
    this.version = version;
    this.source = source;
    this.allowed = allowed;
    this.matchedBy = matchedBy;
    this.canonicalEmail = canonicalEmail;
  }

  /**
   * Lo que dijo el servicio (o el fail mode si no se pudo consultar).
   *
   * @return {@code true} si la decisión es allow
   */
  public boolean decisionIsAllow() {
    return allow;
  }

  /**
   * Motivo: {@code rule}, {@code default}, {@code malformed}, {@code ruleset-suspended}, {@code
   * alias-not-allowed}, {@code off} o {@code unavailable}.
   *
   * @return motivo
   */
  public String reason() {
    return reason;
  }

  /**
   * Mecanismo que decidió: {@code alias-policy}, {@code rule}, {@code default}, {@code malformed} o
   * {@code ruleset-suspended}.
   *
   * @return mecanismo, o {@code null} si el servidor es anterior o no hubo respuesta
   */
  public String matchedBy() {
    return matchedBy;
  }

  /**
   * Forma canónica del email (sin {@code +etiqueta}) según el servicio. Contiene datos personales:
   * no registrarla.
   *
   * @return email canónico, o {@code null} si el servidor es anterior o no hubo respuesta
   */
  public String canonicalEmail() {
    return canonicalEmail;
  }

  /**
   * Id público de la regla que decidió, solo para diagnóstico interno (no mostrar al usuario
   * final).
   *
   * @return id o {@code null}
   */
  public String ruleId() {
    return ruleId;
  }

  /**
   * Versión del ruleset con la que se decidió ({@code 0} si no hubo respuesta).
   *
   * @return versión
   */
  public int version() {
    return version;
  }

  /**
   * Origen de la decisión.
   *
   * @return origen
   */
  public Source source() {
    return source;
  }

  /**
   * Lo que debe hacer la aplicación: en {@code ENFORCE}, {@code decisionIsAllow()}; en {@code
   * SHADOW} y {@code OFF}, siempre {@code true}.
   *
   * @return {@code true} si hay que aceptar el email
   */
  public boolean allowed() {
    return allowed;
  }

  @Override
  public String toString() {
    return "EmailRulesDecision[allow="
        + allow
        + ", reason="
        + reason
        + (matchedBy == null ? "" : ", matchedBy=" + matchedBy)
        + ", source="
        + source
        + ", allowed="
        + allowed
        + "]";
  }
}
