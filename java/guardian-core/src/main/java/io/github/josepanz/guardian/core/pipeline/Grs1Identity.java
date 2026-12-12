package io.github.josepanz.guardian.core.pipeline;

import io.github.josepanz.guardian.core.grs.Grs1Key;
import java.util.Collections;
import java.util.Set;

/** Clave GRS-1 registrada para un kid y la identidad a la que pertenece. Inmutable. */
public final class Grs1Identity {

  private final Grs1Key key;
  private final String clientId;
  private final String tenantId;
  private final Set<String> scopes;

  /**
   * Crea la identidad.
   *
   * @param key clave de verificación
   * @param clientId cliente dueño
   * @param tenantId tenant
   * @param scopes scopes concedidos
   */
  public Grs1Identity(Grs1Key key, String clientId, String tenantId, Set<String> scopes) {
    this.key = key;
    this.clientId = clientId;
    this.tenantId = tenantId;
    this.scopes = Collections.unmodifiableSet(scopes);
  }

  /**
   * Clave.
   *
   * @return clave de verificación
   */
  public Grs1Key key() {
    return key;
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
   * Scopes.
   *
   * @return conjunto inmutable
   */
  public Set<String> scopes() {
    return scopes;
  }
}
