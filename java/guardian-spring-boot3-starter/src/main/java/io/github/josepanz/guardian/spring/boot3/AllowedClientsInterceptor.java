package io.github.josepanz.guardian.spring.boot3;

import io.github.josepanz.guardian.core.mode.AllowedClients;
import io.github.josepanz.guardian.core.mode.GuardianEvent;
import io.github.josepanz.guardian.core.mode.GuardianEventLog;
import io.github.josepanz.guardian.core.mode.GuardianMode;
import io.github.josepanz.guardian.core.pipeline.Principal;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Set;
import org.springframework.core.annotation.AnnotatedElementUtils;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.method.HandlerMethod;
import org.springframework.web.servlet.HandlerInterceptor;

/**
 * Aplica {@link GuardianAllowedClients}: solo los clientes M2M listados pueden llamar al handler.
 * La anotación del método reemplaza a la de la clase. Fallo cerrado: lista vacía = nadie, lista mal
 * armada = nadie, sin principal de guardian = nadie. {@code ENFORCE} responde 403 genérico; {@code
 * SHADOW} registra el rechazo simulado y deja pasar; {@code OFF} no comprueba.
 */
public final class AllowedClientsInterceptor implements HandlerInterceptor {

  private final GuardianMode mode;
  private final GuardianEventLog log;

  /**
   * Crea el interceptor.
   *
   * @param mode modo global
   * @param log destino de los eventos de {@code SHADOW}
   */
  public AllowedClientsInterceptor(GuardianMode mode, GuardianEventLog log) {
    this.mode = mode;
    this.log = log;
  }

  @Override
  public boolean preHandle(HttpServletRequest request, HttpServletResponse response, Object handler)
      throws IOException {
    if (mode == GuardianMode.OFF || !(handler instanceof HandlerMethod)) {
      return true;
    }
    HandlerMethod hm = (HandlerMethod) handler;
    GuardianAllowedClients need =
        AnnotatedElementUtils.findMergedAnnotation(hm.getMethod(), GuardianAllowedClients.class);
    if (need == null) {
      need =
          AnnotatedElementUtils.findMergedAnnotation(
              hm.getBeanType(), GuardianAllowedClients.class);
    }
    if (need == null) {
      return true;
    }
    Authentication a = SecurityContextHolder.getContext().getAuthentication();
    Principal principal =
        a != null && a.getPrincipal() instanceof Principal ? (Principal) a.getPrincipal() : null;
    String reason = null;
    if (principal == null) {
      reason = "NO_PRINCIPAL";
    } else {
      try {
        Set<String> allowed = AllowedClients.parse(Arrays.asList(need.value()));
        if (!AllowedClients.isAllowed(principal, allowed)) {
          reason = "CLIENT_NOT_ALLOWED";
        }
      } catch (IllegalArgumentException e) {
        reason = "GUARDIAN_ALLOWED_CLIENTS_INVALID"; // mal configurado: nadie pasa
      }
    }
    String route = request.getMethod() + " " + request.getRequestURI();
    if (reason == null) {
      if (mode == GuardianMode.SHADOW) {
        log.log(
            GuardianEvent.allow(
                GuardianEvent.Check.ALLOWED_CLIENTS,
                route,
                principal.credentialType(),
                principal.clientId()));
      }
      return true;
    }
    if (mode == GuardianMode.SHADOW) {
      log.log(
          GuardianEvent.deny(
              GuardianEvent.Check.ALLOWED_CLIENTS,
              reason,
              403,
              route,
              principal == null ? null : principal.credentialType(),
              principal == null ? null : principal.clientId()));
      return true;
    }
    response.setStatus(403);
    response.setHeader("Cache-Control", "no-store");
    response.setContentType("application/json");
    response.setCharacterEncoding("UTF-8");
    response.getOutputStream().write("{\"error\":\"forbidden\"}".getBytes(StandardCharsets.UTF_8));
    return false;
  }
}
