package io.github.josepanz.guardian.spring.boot3;

import io.github.josepanz.guardian.core.GuardianException;
import io.github.josepanz.guardian.core.captcha.CaptchaSiteverifyClient;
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
 */
public final class CaptchaInterceptor implements HandlerInterceptor {

  private final CaptchaSiteverifyClient client;
  private final String header;

  /**
   * Crea el interceptor.
   *
   * @param client cliente de siteverify, o {@code null} si el captcha no está configurado (los
   *     handlers con {@code @RequireCaptcha} responden 503)
   * @param header header con el token
   */
  public CaptchaInterceptor(CaptchaSiteverifyClient client, String header) {
    this.client = client;
    this.header = header;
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
    if (need == null) {
      return true;
    }
    if (client == null) {
      // Fallo cerrado: un handler con @RequireCaptcha sin captcha configurado nunca pasa.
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
          return true;
        }
        error = "captcha_invalid";
      } catch (GuardianException e) {
        status = CredentialPipeline.isUnavailable(e) ? 503 : 403;
        error = status == 503 ? "service_unavailable" : "captcha_invalid";
      }
    }
    reject(response, status, error);
    return false;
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
