package io.github.josepanz.guardian.spring.boot3;

import io.github.josepanz.guardian.core.mode.GuardianEvent;
import io.github.josepanz.guardian.core.mode.GuardianEventLog;
import io.github.josepanz.guardian.core.mode.GuardianMode;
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

/**
 * Aplica {@link RequireStepUp}: responde 401 con el desafío RFC 9470 si el token no alcanza. Con
 * modo {@code SHADOW} solo registra el rechazo simulado y deja pasar; con {@code OFF} no comprueba.
 */
public final class StepUpInterceptor implements HandlerInterceptor {

  private final Clock clock;
  private final GuardianMode mode;
  private final GuardianEventLog log;

  /**
   * Crea el interceptor en modo {@code ENFORCE}.
   *
   * @param clock reloj
   */
  public StepUpInterceptor(Clock clock) {
    this(clock, GuardianMode.ENFORCE, null);
  }

  /**
   * Crea el interceptor con modo.
   *
   * @param clock reloj
   * @param mode {@code OFF}, {@code SHADOW} o {@code ENFORCE}
   * @param log destino de los eventos de {@code SHADOW} ({@code null} = {@code java.util.logging})
   */
  public StepUpInterceptor(Clock clock, GuardianMode mode, GuardianEventLog log) {
    this.clock = clock;
    this.mode = mode == null ? GuardianMode.ENFORCE : mode;
    this.log = log == null ? GuardianEventLog.jul() : log;
  }

  @Override
  public boolean preHandle(HttpServletRequest request, HttpServletResponse response, Object handler)
      throws IOException {
    if (mode == GuardianMode.OFF || !(handler instanceof HandlerMethod)) {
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
    boolean principalKnown = a != null && a.getPrincipal() instanceof Principal;
    String route = request.getMethod() + " " + request.getRequestURI();
    if (mode == GuardianMode.SHADOW) {
      Principal p = principalKnown ? (Principal) a.getPrincipal() : null;
      String type = p == null ? null : p.credentialType();
      String client = p == null ? null : p.clientId();
      log.log(
          challenge == null
              ? GuardianEvent.allow(GuardianEvent.Check.ACCESS, route, type, client)
              : GuardianEvent.deny(
                  GuardianEvent.Check.ACCESS, "STEP_UP_REQUIRED", 401, route, type, client));
      return true;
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
