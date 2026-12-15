package io.github.josepanz.guardian.spring.boot3;

import io.github.josepanz.guardian.core.GuardianException;
import io.github.josepanz.guardian.core.captcha.CaptchaSiteverifyClient;
import io.github.josepanz.guardian.core.mode.GuardianEvent;
import io.github.josepanz.guardian.core.mode.GuardianEventLog;
import io.github.josepanz.guardian.core.mode.GuardianMode;
import io.github.josepanz.guardian.core.pipeline.CredentialPipeline;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import org.springframework.core.annotation.AnnotatedElementUtils;
import org.springframework.web.method.HandlerMethod;
import org.springframework.web.servlet.HandlerInterceptor;

/**
 * Guard de captcha (siteverify). Fallo cerrado: sin token, token inválido o ya canjeado es 403;
 * servidor de captcha caído es 503. Corre después de la cadena de Spring Security, así que CSRF y
 * Origin se validan ANTES de consumir el token (un CSRF vencido no quema el captcha).
 *
 * <p>Modo ({@link GuardianMode}): {@code ENFORCE} (default) es lo descrito; {@code SHADOW} consulta
 * y registra el resultado pero nunca rechaza; {@code OFF} no consulta.
 */
public final class CaptchaInterceptor implements HandlerInterceptor {

  private final CaptchaSiteverifyClient client;
  private final String header;
  private final GuardianMode mode;
  private final GuardianEventLog log;

  /**
   * Crea el interceptor en modo {@code ENFORCE}.
   *
   * @param client cliente de siteverify, o {@code null} si el captcha no está configurado (los
   *     handlers con {@code @RequireCaptcha} responden 503)
   * @param header header con el token
   */
  public CaptchaInterceptor(CaptchaSiteverifyClient client, String header) {
    this(client, header, GuardianMode.ENFORCE, null);
  }

  /**
   * Crea el interceptor con modo.
   *
   * @param client cliente de siteverify, o {@code null} si no está configurado
   * @param header header con el token
   * @param mode {@code OFF}, {@code SHADOW} o {@code ENFORCE}
   * @param log destino de los eventos de {@code SHADOW} ({@code null} = {@code java.util.logging})
   */
  public CaptchaInterceptor(
      CaptchaSiteverifyClient client, String header, GuardianMode mode, GuardianEventLog log) {
    this.client = client;
    this.header = header;
    this.mode = mode == null ? GuardianMode.ENFORCE : mode;
    this.log = log == null ? GuardianEventLog.jul() : log;
  }

  @Override
  public boolean preHandle(HttpServletRequest request, HttpServletResponse response, Object handler)
      throws IOException {
    if (!(handler instanceof HandlerMethod)) {
      return true;
    }
    HandlerMethod hm = (HandlerMethod) handler;
    RequireCaptcha need =
        AnnotatedElementUtils.findMergedAnnotation(hm.getMethod(), RequireCaptcha.class);
    if (need == null) {
      need = AnnotatedElementUtils.findMergedAnnotation(hm.getBeanType(), RequireCaptcha.class);
    }
    if (need == null || mode == GuardianMode.OFF) {
      return true;
    }
    boolean shadow = mode == GuardianMode.SHADOW;
    String route = request.getMethod() + " " + request.getRequestURI();
    if (client == null) {
      // Fallo cerrado: un handler con @RequireCaptcha sin captcha configurado nunca pasa.
      if (shadow) {
        shadowDeny(route, "CAPTCHA_NOT_CONFIGURED", 503);
        return true;
      }
      reject(response, 503, "captcha_not_configured");
      return false;
    }
    int status = 403;
    String error = "captcha_required";
    String token = request.getHeader(header);
    if (token != null) {
      try {
        if (client.verify(
            token, request.getRemoteAddr(), need.action().isEmpty() ? null : need.action())) {
          if (shadow) {
            log.log(GuardianEvent.allow(GuardianEvent.Check.CAPTCHA, route, null, null));
          }
          return true;
        }
        error = "captcha_invalid";
      } catch (GuardianException e) {
        status = CredentialPipeline.isUnavailable(e) ? 503 : 403;
        error = status == 503 ? "service_unavailable" : "captcha_invalid";
      } catch (RuntimeException e) {
        if (!shadow) {
          throw e;
        }
        shadowDeny(route, "INTERNAL_ERROR", 0);
        return true;
      }
    }
    if (shadow) {
      shadowDeny(route, error.toUpperCase(java.util.Locale.ROOT), status);
      return true;
    }
    reject(response, status, error);
    return false;
  }

  private void shadowDeny(String route, String reason, int status) {
    log.log(GuardianEvent.deny(GuardianEvent.Check.CAPTCHA, reason, status, route, null, null));
  }

  private static void reject(HttpServletResponse response, int status, String error)
      throws IOException {
    response.setStatus(status);
    response.setHeader("Cache-Control", "no-store");
    response.setContentType("application/json");
    response
        .getOutputStream()
        .write(("{\"error\":\"" + error + "\"}").getBytes(StandardCharsets.UTF_8));
  }
}
