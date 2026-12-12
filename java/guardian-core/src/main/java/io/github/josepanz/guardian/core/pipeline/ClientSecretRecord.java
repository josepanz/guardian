package io.github.josepanz.guardian.core.pipeline;

import io.github.josepanz.guardian.core.crypto.Bytes;
import java.util.Collections;
import java.util.Set;

/**
 * Registro de un secreto de cliente {@code gcs1_} tal como lo guarda el integrador: solo el lookup
 * (HMAC con clave), nunca el secreto. {@code toString} no expone material.
 */
public final class ClientSecretRecord {

  private final String clientId;
  private final String tenantId;
  private final long masterKeyVersion;
  private final byte[] lookup;
  private final String status;
  private final Long expiresAt;
  private final Set<String> scopes;

  /**
   * Crea el registro.
   *
   * @param clientId id del cliente
   * @param tenantId tenant
   * @param masterKeyVersion versión de master key con la que se calculó el lookup
   * @param lookup HMAC-SHA256 del secreto (se copia)
   * @param status {@code active} u otro
   * @param expiresAt vencimiento en segundos Unix o {@code null}
   * @param scopes scopes concedidos
   */
  public ClientSecretRecord(
      String clientId,
      String tenantId,
      long masterKeyVersion,
      byte[] lookup,
      String status,
      Long expiresAt,
      Set<String> scopes) {
    this.clientId = clientId;
    this.tenantId = tenantId;
    this.masterKeyVersion = masterKeyVersion;
    this.lookup = lookup.clone();
    this.status = status;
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
   * Tenant.
   *
   * @return tenant
   */
  public String tenantId() {
    return tenantId;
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
   * Lookup guardado.
   *
   * @return copia; el llamador debe borrarla
   */
  public byte[] lookup() {
    return lookup.clone();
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
   * Vencimiento.
   *
   * @return segundos Unix o {@code null}
   */
  public Long expiresAt() {
    return expiresAt;
  }

  /**
   * Scopes concedidos.
   *
   * @return conjunto inmutable
   */
  public Set<String> scopes() {
    return scopes;
  }

  /** Borra el lookup en memoria (best-effort). */
  public void wipe() {
    Bytes.wipe(lookup);
  }

  @Override
  public String toString() {
    return "ClientSecretRecord[client=" + clientId + ", lookup=***]";
  }
}
