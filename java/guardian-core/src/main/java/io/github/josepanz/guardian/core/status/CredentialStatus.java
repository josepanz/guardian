package io.github.josepanz.guardian.core.status;

import java.util.Collections;
import java.util.Set;

/** Estado vigente de una credencial según {@code GET /v1/credentials/status}. Inmutable. */
public final class CredentialStatus {

  private final String clientId;
  private final String kid;
  private final String status;
  private final Long generation;
  private final Long graceUntil;
  private final Long expiresAt;
  private final Set<String> scopes;

  /**
   * Crea el estado.
   *
   * @param clientId cliente dueño
   * @param kid kid de la credencial
   * @param status {@code active}, {@code suspended}, {@code revoked} o {@code expired}
   * @param generation generación vigente o {@code null}
   * @param graceUntil fin de gracia (segundos Unix) o {@code null}
   * @param expiresAt vencimiento (segundos Unix) o {@code null}
   * @param scopes scopes si el servidor los informa; vacío si no
   */
  public CredentialStatus(
      String clientId,
      String kid,
      String status,
      Long generation,
      Long graceUntil,
      Long expiresAt,
      Set<String> scopes) {
    this.clientId = clientId;
    this.kid = kid;
    this.status = status;
    this.generation = generation;
    this.graceUntil = graceUntil;
    this.expiresAt = expiresAt;
    this.scopes = Collections.unmodifiableSet(scopes);
  }

  /**
   * Cliente.
   *
   * @return client id
   */
  public String clientId() {
    return clientId;
  }

  /**
   * Kid.
   *
   * @return kid
   */
  public String kid() {
    return kid;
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
   * Generación.
   *
   * @return generación o {@code null}
   */
  public Long generation() {
    return generation;
  }

  /**
   * Fin de gracia.
   *
   * @return segundos Unix o {@code null}
   */
  public Long graceUntil() {
    return graceUntil;
  }

  /**
   * Vencimiento.
   *
   * @return segundos Unix o {@code null}
   */
  public Long expiresAt() {
    return expiresAt;
  }

  /**
   * Scopes informados.
   *
   * @return conjunto inmutable (posiblemente vacío)
   */
  public Set<String> scopes() {
    return scopes;
  }
}
