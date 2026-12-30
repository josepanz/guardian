package io.github.josepanz.guardian.spring.boot3;

import io.github.josepanz.guardian.core.GuardianException;
import io.github.josepanz.guardian.core.captcha.CaptchaFailMode;
import io.github.josepanz.guardian.core.captcha.CaptchaPolicy;
import io.github.josepanz.guardian.core.captcha.CaptchaSiteverifyClient;
import io.github.josepanz.guardian.core.captcha.CaptchaVerification;
import io.github.josepanz.guardian.core.mode.GuardianEvent;
import io.github.josepanz.guardian.core.mode.GuardianEventLog;
import io.github.josepanz.guardian.core.mode.GuardianMode;
import io.github.josepanz.guardian.core.pipeline.CredentialPipeline;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.logging.Logger;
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

  private static final Logger LOG = Logger.getLogger(CaptchaInterceptor.class.getName());

  private final CaptchaSiteverifyClient client;
  private final String header;
  private final GuardianMode mode;
  private final GuardianEventLog log;
  private final List<String> hostnames;
  private final CaptchaFailMode failMode;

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
    this(client, header, mode, log, null, CaptchaFailMode.CLOSED);
  }

  /**
   * Crea el interceptor con modo, hostnames aceptados y comportamiento sin respuesta.
   *
   * @param client cliente de siteverify, o {@code null} si no está configurado
   * @param header header con el token
   * @param mode {@code OFF}, {@code SHADOW} o {@code ENFORCE}
   * @param log destino de los eventos de {@code SHADOW} ({@code null} = {@code java.util.logging})
   * @param hostnames hostnames aceptados ({@code null} o vacío = no se exige)
   * @param failMode qué hacer si el servidor no responde ({@code null} = {@code CLOSED})
   */
  public CaptchaInterceptor(
      CaptchaSiteverifyClient client,
      String header,
      GuardianMode mode,
      GuardianEventLog log,
      List<String> hostnames,
      CaptchaFailMode failMode) {
    this.hostnames = hostnames == null || hostnames.isEmpty() ? null : hostnames;
    this.failMode = failMode == null ? CaptchaFailMode.CLOSED : failMode;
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
        CaptchaPolicy policy =
            CaptchaPolicy.defaults()
                .withExpectedAction(need.action().isEmpty() ? null : need.action())
                .withHostnames(hostnames)
                .withFailMode(
                    need.failMode().isEmpty() ? failMode : parseFailMode(need.failMode()));
        CaptchaVerification result = client.check(token, request.getRemoteAddr(), policy);
        if (result.success()) {
          if (result.failOpen()) {
            LOG.warning("captcha fail-open: el servidor de captcha no respondió en " + route);
          }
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

  static CaptchaFailMode parseFailMode(String value) {
    if (value == null || value.isEmpty() || "closed".equalsIgnoreCase(value)) {
      return CaptchaFailMode.CLOSED;
    }
    if ("open".equalsIgnoreCase(value)) {
      return CaptchaFailMode.OPEN;
    }
    throw new IllegalArgumentException("guardian.captcha.fail-mode inválido: " + value);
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
