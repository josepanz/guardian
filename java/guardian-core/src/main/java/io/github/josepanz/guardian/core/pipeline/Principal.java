package io.github.josepanz.guardian.core.pipeline;

import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.Set;

/** Identidad autenticada (usuario o API Client) con sus scopes y permisos. Inmutable. */
public final class Principal {

  private final String credentialType;
  private final String subject;
  private final String tenantId;
  private final String clientId;
  private final Set<String> scopes;
  private final Set<String> permissions;
  private final String acr;
  private final Long authTime;

  /**
   * Crea el principal.
   *
   * @param credentialType tipo de credencial con el que se autenticó
   * @param subject sujeto
   * @param tenantId tenant o {@code null}
   * @param clientId cliente o {@code null}
   * @param scopes scopes {@code dominio:acción}
   * @param permissions permisos {@code recurso:acción}
   * @param acr nivel de autenticación o {@code null}
   * @param authTime instante de la autenticación del usuario (segundos Unix) o {@code null}
   */
  public Principal(
      String credentialType,
      String subject,
      String tenantId,
      String clientId,
      Set<String> scopes,
      Set<String> permissions,
      String acr,
      Long authTime) {
    this.credentialType = credentialType;
    this.subject = subject;
    this.tenantId = tenantId;
    this.clientId = clientId;
    this.scopes = Collections.unmodifiableSet(new LinkedHashSet<String>(scopes));
    this.permissions = Collections.unmodifiableSet(new LinkedHashSet<String>(permissions));
    this.acr = acr;
    this.authTime = authTime;
  }

  /**
   * Tipo de credencial.
   *
   * @return tipo
   */
  public String credentialType() {
    return credentialType;
  }

  /**
   * Sujeto.
   *
   * @return subject
   */
  public String subject() {
    return subject;
  }

  /**
   * Tenant.
   *
   * @return tenant o {@code null}
   */
  public String tenantId() {
    return tenantId;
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
   * Scopes.
   *
   * @return conjunto inmutable
   */
  public Set<String> scopes() {
    return scopes;
  }

  /**
   * Permisos.
   *
   * @return conjunto inmutable
   */
  public Set<String> permissions() {
    return permissions;
  }

  /**
   * Nivel de autenticación.
   *
   * @return acr o {@code null}
   */
  public String acr() {
    return acr;
  }

  /**
   * Instante de autenticación.
   *
   * @return segundos Unix o {@code null}
   */
  public Long authTime() {
    return authTime;
  }

  /**
   * Cubre un scope (con comodín {@code dominio:*}).
   *
   * @param required scope requerido
   * @return {@code true} si algún scope concedido lo cubre
   */
  public boolean hasScope(String required) {
    return Permissions.covers(scopes, required);
  }

  /**
   * Cubre un permiso (con comodín {@code recurso:*}).
   *
   * @param required permiso requerido
   * @return {@code true} si algún permiso concedido lo cubre
   */
  public boolean hasPermission(String required) {
    return Permissions.covers(permissions, required);
  }

  /**
   * Cubre un permiso del catálogo de un recurso (gramática ampliada, comodín final por prefijo). La
   * audiencia del token ya la validó el verificador Bearer (obligatoria con JWKS).
   *
   * @param required permiso requerido, p. ej. {@code orders:items:read}
   * @return {@code true} si algún permiso concedido lo cubre
   */
  public boolean hasResourcePermission(String required) {
    return Permissions.resourceCovers(permissions, required);
  }

  @Override
  public String toString() {
    return "Principal[" + credentialType + ", sub=" + subject + ", client=" + clientId + "]";
  }
}
