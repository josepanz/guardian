package io.github.josepanz.guardian.spring.boot3;

import io.github.josepanz.guardian.core.pipeline.Principal;
import io.github.josepanz.guardian.core.pipeline.StepUp;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import org.springframework.core.annotation.AnnotatedElementUtils;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.method.HandlerMethod;
import org.springframework.web.servlet.HandlerInterceptor;

/** Aplica {@link RequireStepUp}: responde 401 con el desafío RFC 9470 si el token no alcanza. */
public final class StepUpInterceptor implements HandlerInterceptor {

  private final Clock clock;

  /**
   * Crea el interceptor.
   *
   * @param clock reloj
   */
  public StepUpInterceptor(Clock clock) {
    this.clock = clock;
  }

  @Override
  public boolean preHandle(HttpServletRequest request, HttpServletResponse response, Object handler)
      throws IOException {
    if (!(handler instanceof HandlerMethod)) {
      return true;
    }
    HandlerMethod hm = (HandlerMethod) handler;
    RequireStepUp need =
        AnnotatedElementUtils.findMergedAnnotation(hm.getMethod(), RequireStepUp.class);
    if (need == null) {
      need = AnnotatedElementUtils.findMergedAnnotation(hm.getBeanType(), RequireStepUp.class);
    }
    if (need == null) {
      return true;
    }
    Authentication a = SecurityContextHolder.getContext().getAuthentication();
    String challenge = null;
    if (a != null && a.getPrincipal() instanceof Principal) {
      challenge =
          StepUp.challengeIfInsufficient(
              (Principal) a.getPrincipal(),
              need.acr().isEmpty() ? null : need.acr(),
              need.maxAge() < 0 ? null : Long.valueOf(need.maxAge()),
              clock.millis() / 1000L);
    } else {
      challenge = "Bearer"; // sin principal de guardian no se puede probar nada: fallo cerrado
    }
    if (challenge == null) {
      return true;
    }
    response.setStatus(401);
    response.setHeader("Cache-Control", "no-store");
    response.setHeader("WWW-Authenticate", challenge);
    response.setContentType("application/json");
    response
        .getOutputStream()
        .write("{\"error\":\"insufficient_user_authentication\"}".getBytes(StandardCharsets.UTF_8));
    return false;
  }
}
