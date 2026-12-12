package io.github.josepanz.guardian.core.credverify;

import java.util.Collections;
import java.util.List;

/**
 * Principal de una verificación válida ({@code active: true}, CREDENTIAL-VERIFY §5.1). Inmutable.
 */
public final class VerifyResult {

  private final String type;
  private final String clientId;
  private final String sub;
  private final String tenant;
  private final List<String> scopes;
  private final String kid;
  private final String profile;
  private final Long exp;
  private final int cacheTtl;

  VerifyResult(
      String type,
      String clientId,
      String sub,
      String tenant,
      List<String> scopes,
      String kid,
      String profile,
      Long exp,
      int cacheTtl) {
    this.type = type;
    this.clientId = clientId;
    this.sub = sub;
    this.tenant = tenant;
    this.scopes = Collections.unmodifiableList(scopes);
    this.kid = kid;
    this.profile = profile;
    this.exp = exp;
    this.cacheTtl = cacheTtl;
  }

  /**
   * Tipo.
   *
   * @return tipo verificado
   */
  public String type() {
    return type;
  }

  /**
   * Cliente.
   *
   * @return {@code client_id}
   */
  public String clientId() {
    return clientId;
  }

  /**
   * Sujeto.
   *
   * @return {@code sub}
   */
  public String sub() {
    return sub;
  }

  /**
   * Tenant.
   *
   * @return identificador público del tenant
   */
  public String tenant() {
    return tenant;
  }

  /**
   * Scopes.
   *
   * @return scopes efectivos
   */
  public List<String> scopes() {
    return scopes;
  }

  /**
   * Kid.
   *
   * @return kid o {@code null}
   */
  public String kid() {
    return kid;
  }

  /**
   * Perfil.
   *
   * @return perfil heredado o {@code null}
   */
  public String profile() {
    return profile;
  }

  /**
   * Vencimiento.
   *
   * @return segundos Unix o {@code null} si no vence
   */
  public Long exp() {
    return exp;
  }

  /**
   * TTL de caché.
   *
   * @return segundos (0 a 60)
   */
  public int cacheTtl() {
    return cacheTtl;
  }
}
