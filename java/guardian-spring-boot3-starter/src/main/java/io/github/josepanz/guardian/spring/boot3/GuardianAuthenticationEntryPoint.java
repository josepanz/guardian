package io.github.josepanz.guardian.spring.boot3;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.logging.Level;
import java.util.logging.Logger;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.web.AuthenticationEntryPoint;

/**
 * Respuesta de rechazo: 401 genérico con {@code WWW-Authenticate: Bearer} y 503 si la causa es de
 * infraestructura. El motivo solo va al log (nivel FINE), nunca al cuerpo.
 */
public final class GuardianAuthenticationEntryPoint implements AuthenticationEntryPoint {

  private static final Logger LOG =
      Logger.getLogger(GuardianAuthenticationEntryPoint.class.getName());

  @Override
  public void commence(
      HttpServletRequest request, HttpServletResponse response, AuthenticationException e)
      throws IOException {
    boolean down =
        e instanceof GuardianAuthenticationException
            && ((GuardianAuthenticationException) e).isUnavailable();
    if (e instanceof GuardianAuthenticationException) {
      LOG.log(Level.FINE, "rechazo guardian: {0}", ((GuardianAuthenticationException) e).getCode());
    }
    response.setStatus(down ? 503 : 401);
    response.setHeader("Cache-Control", "no-store");
    if (!down) {
      response.setHeader("WWW-Authenticate", "Bearer");
    }
    response.setContentType("application/json");
    response.setCharacterEncoding("UTF-8");
    response
        .getOutputStream()
        .write(
            (down ? "{\"error\":\"service_unavailable\"}" : "{\"error\":\"unauthorized\"}")
                .getBytes(StandardCharsets.UTF_8));
  }
}
