package io.github.josepanz.guardian.spring.boot3;

import io.github.josepanz.guardian.core.GuardianException;
import io.github.josepanz.guardian.core.pipeline.Credential;
import io.github.josepanz.guardian.core.pipeline.CredentialPipeline;
import io.github.josepanz.guardian.core.pipeline.Principal;
import java.time.Clock;
import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;

/**
 * Adapter de Spring Security sobre el pipeline del core: es el equivalente Java de extractor →
 * verifier → resolver. Reutiliza los MISMOS verifiers que el filtro servlet; no hay criptografía ni
 * lógica de credenciales acá.
 */
public final class GuardianAuthenticationProvider implements AuthenticationProvider {

  private final CredentialPipeline pipeline;
  private final GuardianAuthoritiesConverter converter;
  private final Clock clock;

  /**
   * Crea el provider.
   *
   * @param pipeline pipeline de credenciales
   * @param converter conversor de authorities
   * @param clock reloj
   */
  public GuardianAuthenticationProvider(
      CredentialPipeline pipeline, GuardianAuthoritiesConverter converter, Clock clock) {
    this.pipeline = pipeline;
    this.converter = converter;
    this.clock = clock;
  }

  @Override
  public Authentication authenticate(Authentication authentication) throws AuthenticationException {
    GuardianAuthenticationToken token = (GuardianAuthenticationToken) authentication;
    Credential credential = token.getCredentialToVerify();
    if (credential == null) {
      return authentication;
    }
    try {
      Principal p = pipeline.verify(credential, clock.millis() / 1000L);
      return new GuardianAuthenticationToken(p, converter.convert(p));
    } catch (GuardianException e) {
      throw new GuardianAuthenticationException(e.getCode(), CredentialPipeline.isUnavailable(e));
    } finally {
      credential.wipe();
    }
  }

  @Override
  public boolean supports(Class<?> authentication) {
    return GuardianAuthenticationToken.class.isAssignableFrom(authentication);
  }
}
