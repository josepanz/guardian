package io.github.josepanz.guardian.spring.boot3;

import io.github.josepanz.guardian.core.pipeline.Credential;
import io.github.josepanz.guardian.core.pipeline.Principal;
import java.util.Collection;
import java.util.Collections;
import org.springframework.security.authentication.AbstractAuthenticationToken;
import org.springframework.security.core.GrantedAuthority;

/**
 * Token de Spring Security con dos estados: sin autenticar (lleva la {@link Credential} extraída) y
 * autenticado (lleva el {@link Principal} del core y sus authorities {@code SCOPE_} y {@code
 * PERM_}).
 */
public final class GuardianAuthenticationToken extends AbstractAuthenticationToken {

  private static final long serialVersionUID = 1L;

  private final transient Credential credential;
  private final transient Principal principal;

  /**
   * Token sin autenticar.
   *
   * @param credential credencial extraída del request
   */
  public GuardianAuthenticationToken(Credential credential) {
    super(Collections.<GrantedAuthority>emptyList());
    this.credential = credential;
    this.principal = null;
  }

  /**
   * Token autenticado.
   *
   * @param principal principal del core
   * @param authorities authorities derivadas
   */
  public GuardianAuthenticationToken(
      Principal principal, Collection<? extends GrantedAuthority> authorities) {
    super(authorities);
    this.credential = null;
    this.principal = principal;
    super.setAuthenticated(true);
  }

  /**
   * Credencial pendiente de verificar.
   *
   * @return credencial o {@code null} si ya está autenticado
   */
  public Credential getCredentialToVerify() {
    return credential;
  }

  @Override
  public Object getCredentials() {
    return null; // nunca se expone el secreto
  }

  @Override
  public Object getPrincipal() {
    return principal;
  }

  @Override
  public String getName() {
    return principal == null ? "" : principal.subject();
  }
}
