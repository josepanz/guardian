package io.github.josepanz.guardian.core.gak;

/** Registro de una key derivada tal como lo guarda la base (sin el secreto). Inmutable. */
public final class ApiKeyRecord {

  private final String kid;
  private final String env;
  private final long masterKeyVersion;
  private final String tenant;
  private final String client;
  private final long generation;
  private final String status;
  private final Long expiresAt;
  private final Long graceUntil;

  /**
   * Crea el registro.
   *
   * @param kid identificador público
   * @param env entorno registrado
   * @param masterKeyVersion versión de la master key con la que se derivó
   * @param tenant tenant
   * @param client cliente
   * @param generation generación vigente (1 o más)
   * @param status {@code active}, {@code revoked} u otro
   * @param expiresAt expiración en segundos Unix o {@code null}
   * @param graceUntil fin de la gracia de la generación anterior o {@code null}
   */
  public ApiKeyRecord(
      String kid,
      String env,
      long masterKeyVersion,
      String tenant,
      String client,
      long generation,
      String status,
      Long expiresAt,
      Long graceUntil) {
    this.kid = kid;
    this.env = env;
    this.masterKeyVersion = masterKeyVersion;
    this.tenant = tenant;
    this.client = client;
    this.generation = generation;
    this.status = status;
    this.expiresAt = expiresAt;
    this.graceUntil = graceUntil;
  }

  /**
   * Kid.
   *
   * @return identificador público
   */
  public String kid() {
    return kid;
  }

  /**
   * Entorno registrado.
   *
   * @return env
   */
  public String env() {
    return env;
  }

  /**
   * Versión de master key.
   *
   * @return versión
   */
  public long masterKeyVersion() {
    return masterKeyVersion;
  }

  /**
   * Tenant.
   *
   * @return tenant
   */
  public String tenant() {
    return tenant;
  }

  /**
   * Cliente.
   *
   * @return cliente
   */
  public String client() {
    return client;
  }

  /**
   * Generación vigente.
   *
   * @return generación
   */
  public long generation() {
    return generation;
  }

  /**
   * Estado.
   *
   * @return estado textual
   */
  public String status() {
    return status;
  }

  /**
   * Expiración.
   *
   * @return segundos Unix o {@code null}
   */
  public Long expiresAt() {
    return expiresAt;
  }

  /**
   * Fin de gracia de la generación anterior.
   *
   * @return segundos Unix o {@code null}
   */
  public Long graceUntil() {
    return graceUntil;
  }
}
