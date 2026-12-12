package io.github.josepanz.guardian.core.token;

import java.util.Collections;
import java.util.Map;

/** Claims de un access token ya verificado. Inmutable. */
public final class AccessTokenClaims {

  private final Map<String, Object> claims;

  AccessTokenClaims(Map<String, Object> claims) {
    this.claims = Collections.unmodifiableMap(claims);
  }

  /**
   * Todos los claims.
   *
   * @return mapa inmutable
   */
  public Map<String, Object> all() {
    return claims;
  }

  /**
   * Sujeto.
   *
   * @return {@code sub}
   */
  public String subject() {
    return (String) claims.get("sub");
  }

  /**
   * Identificador del token.
   *
   * @return {@code jti}
   */
  public String jwtId() {
    return (String) claims.get("jti");
  }

  /**
   * Tenant.
   *
   * @return {@code tid}
   */
  public String tenantId() {
    return (String) claims.get("tid");
  }

  /**
   * Cliente.
   *
   * @return {@code client_id}
   */
  public String clientId() {
    return (String) claims.get("client_id");
  }
}
