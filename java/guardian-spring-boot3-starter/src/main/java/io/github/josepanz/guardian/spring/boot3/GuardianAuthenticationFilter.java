package io.github.josepanz.guardian.spring.boot3;

import io.github.josepanz.guardian.core.GuardianException;
import io.github.josepanz.guardian.core.mode.GuardianEvent;
import io.github.josepanz.guardian.core.mode.GuardianEventLog;
import io.github.josepanz.guardian.core.mode.GuardianMode;
import io.github.josepanz.guardian.core.pipeline.Credential;
import io.github.josepanz.guardian.core.pipeline.CredentialPipeline;
import io.github.josepanz.guardian.core.pipeline.Principal;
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
 *
 * <p>Modo ({@link GuardianMode}): {@code ENFORCE} (default) es lo descrito; {@code SHADOW} verifica
 * y registra el resultado pero nunca rechaza (si falló, la request sigue sin principal); {@code
 * OFF} no verifica ni expone principal. Con modo distinto de {@code ENFORCE} la cadena por defecto
 * del starter no exige autenticación; si la aplicación define la suya debe hacer lo mismo.
 */
public final class GuardianAuthenticationFilter extends OncePerRequestFilter {

  private final CredentialPipeline pipeline;
  private final AuthenticationManager manager;
  private final AuthenticationEntryPoint entryPoint;
  private final int maxBodyBytes;
  private final GuardianMode mode;
  private final GuardianEventLog eventLog;

  /**
   * Crea el filtro en modo {@code ENFORCE}.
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
    this(pipeline, provider, entryPoint, maxBodyBytes, GuardianMode.ENFORCE, null);
  }

  /**
   * Crea el filtro con modo.
   *
   * @param pipeline pipeline (para extraer)
   * @param provider provider que verifica
   * @param entryPoint respuesta de rechazo
   * @param maxBodyBytes tope del cuerpo para GRS-1
   * @param mode {@code OFF}, {@code SHADOW} o {@code ENFORCE}
   * @param eventLog destino de los eventos de {@code SHADOW} ({@code null} = {@code
   *     java.util.logging})
   */
  public GuardianAuthenticationFilter(
      CredentialPipeline pipeline,
      GuardianAuthenticationProvider provider,
      AuthenticationEntryPoint entryPoint,
      int maxBodyBytes,
      GuardianMode mode,
      GuardianEventLog eventLog) {
    this.pipeline = pipeline;
    this.manager = new ProviderManager(provider);
    this.entryPoint = entryPoint;
    this.maxBodyBytes = maxBodyBytes;
    this.mode = mode == null ? GuardianMode.ENFORCE : mode;
    this.eventLog = eventLog == null ? GuardianEventLog.jul() : eventLog;
  }

  private void shadowDeny(HttpServletRequest request, String reason, int status) {
    eventLog.log(
        GuardianEvent.deny(
            GuardianEvent.Check.ACCESS,
            reason,
            status,
            request.getMethod() + " " + request.getRequestURI(),
            null,
            null));
  }

  @Override
  protected void doFilterInternal(
      HttpServletRequest request, HttpServletResponse response, FilterChain chain)
      throws ServletException, IOException {
    if (mode == GuardianMode.OFF) {
      chain.doFilter(request, response); // no verifica ni expone principal
      return;
    }
    boolean shadow = mode == GuardianMode.SHADOW;
    HttpServletRequest effective;
    List<Credential> found;
    try {
      effective = ServletCredentials.withBodyIfSigned(request, maxBodyBytes);
      found = pipeline.extractAll(ServletCredentials.from(effective, maxBodyBytes));
    } catch (GuardianException e) {
      if (shadow) {
        shadowDeny(request, e.getCode(), "BODY_TOO_LARGE".equals(e.getCode()) ? 413 : 401);
        chain.doFilter(request, response);
        return;
      }
      if ("BODY_TOO_LARGE".equals(e.getCode())) {
        response.sendError(413);
      } else {
        entryPoint.commence(
            request, response, new GuardianAuthenticationException(e.getCode(), false));
      }
      return;
    } catch (RuntimeException e) {
      if (!shadow) {
        throw e;
      }
      shadowDeny(request, "INTERNAL_ERROR", 0);
      chain.doFilter(request, response);
      return;
    }
    if (found.isEmpty()) {
      if (shadow) {
        shadowDeny(request, "NO_CREDENTIALS", 401);
      }
      chain.doFilter(effective, response);
      return;
    }
    if (found.size() > 1) {
      for (Credential c : found) {
        c.wipe();
      }
      if (shadow) {
        shadowDeny(request, "AMBIGUOUS_CREDENTIALS", 401);
        chain.doFilter(effective, response);
        return;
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
      if (shadow && auth.getPrincipal() instanceof Principal) {
        Principal p = (Principal) auth.getPrincipal();
        eventLog.log(
            GuardianEvent.allow(
                GuardianEvent.Check.ACCESS,
                request.getMethod() + " " + request.getRequestURI(),
                p.credentialType(),
                p.clientId()));
      }
    } catch (AuthenticationException e) {
      SecurityContextHolder.clearContext();
      if (shadow) {
        shadowDeny(
            request,
            e instanceof GuardianAuthenticationException
                ? ((GuardianAuthenticationException) e).getCode()
                : "INVALID_CREDENTIAL",
            e instanceof GuardianAuthenticationException
                    && ((GuardianAuthenticationException) e).isUnavailable()
                ? 503
                : 401);
        chain.doFilter(effective, response);
        return;
      }
      entryPoint.commence(effective, response, e);
      return;
    } catch (RuntimeException e) {
      if (!shadow) {
        throw e;
      }
      SecurityContextHolder.clearContext();
      shadowDeny(request, "INTERNAL_ERROR", 0);
      chain.doFilter(effective, response);
      return;
    }
    chain.doFilter(effective, response);
  }
}
