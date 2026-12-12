package io.github.josepanz.guardian.spring.boot3;

import io.github.josepanz.guardian.core.GuardianException;
import io.github.josepanz.guardian.core.pipeline.Credential;
import io.github.josepanz.guardian.core.pipeline.CredentialPipeline;
import io.github.josepanz.guardian.servlet.jakarta.ServletCredentials;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.util.List;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.ProviderManager;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.AuthenticationEntryPoint;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * Filtro que extrae la credencial con los extractores del pipeline y delega la verificación en el
 * {@link GuardianAuthenticationProvider}. Sin credencial deja pasar el request como anónimo (las
 * reglas de autorización lo rechazan: fallo cerrado); con más de una credencial rechaza por
 * ambigüedad.
 */
public final class GuardianAuthenticationFilter extends OncePerRequestFilter {

  private final CredentialPipeline pipeline;
  private final AuthenticationManager manager;
  private final AuthenticationEntryPoint entryPoint;
  private final int maxBodyBytes;

  /**
   * Crea el filtro.
   *
   * @param pipeline pipeline (para extraer)
   * @param provider provider que verifica
   * @param entryPoint respuesta de rechazo
   * @param maxBodyBytes tope del cuerpo para GRS-1
   */
  public GuardianAuthenticationFilter(
      CredentialPipeline pipeline,
      GuardianAuthenticationProvider provider,
      AuthenticationEntryPoint entryPoint,
      int maxBodyBytes) {
    this.pipeline = pipeline;
    this.manager = new ProviderManager(provider);
    this.entryPoint = entryPoint;
    this.maxBodyBytes = maxBodyBytes;
  }

  @Override
  protected void doFilterInternal(
      HttpServletRequest request, HttpServletResponse response, FilterChain chain)
      throws ServletException, IOException {
    HttpServletRequest effective;
    List<Credential> found;
    try {
      effective = ServletCredentials.withBodyIfSigned(request, maxBodyBytes);
      found = pipeline.extractAll(ServletCredentials.from(effective, maxBodyBytes));
    } catch (GuardianException e) {
      if ("BODY_TOO_LARGE".equals(e.getCode())) {
        response.sendError(413);
      } else {
        entryPoint.commence(
            request, response, new GuardianAuthenticationException(e.getCode(), false));
      }
      return;
    }
    if (found.isEmpty()) {
      chain.doFilter(effective, response);
      return;
    }
    if (found.size() > 1) {
      for (Credential c : found) {
        c.wipe();
      }
      entryPoint.commence(
          effective, response, new GuardianAuthenticationException("AMBIGUOUS_CREDENTIALS", false));
      return;
    }
    try {
      Authentication auth = manager.authenticate(new GuardianAuthenticationToken(found.get(0)));
      SecurityContext ctx = SecurityContextHolder.createEmptyContext();
      ctx.setAuthentication(auth);
      SecurityContextHolder.setContext(ctx);
    } catch (AuthenticationException e) {
      SecurityContextHolder.clearContext();
      entryPoint.commence(effective, response, e);
      return;
    }
    chain.doFilter(effective, response);
  }
}
