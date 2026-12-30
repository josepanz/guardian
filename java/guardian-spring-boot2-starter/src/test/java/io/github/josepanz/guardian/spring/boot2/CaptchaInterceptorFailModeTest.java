package io.github.josepanz.guardian.spring.boot2;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.github.josepanz.guardian.core.captcha.CaptchaFailMode;
import io.github.josepanz.guardian.core.captcha.CaptchaSiteverifyClient;
import io.github.josepanz.guardian.core.http.UrlConnectionTransport;
import io.github.josepanz.guardian.core.mode.GuardianMode;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.web.method.HandlerMethod;

class CaptchaInterceptorFailModeTest {

  public static class Handlers {
    @RequireCaptcha
    public void plain() {}

    @RequireCaptcha(failMode = "open")
    public void open() {}
  }

  private static int status(CaptchaFailMode global, String method, String token) throws Exception {
    CaptchaSiteverifyClient down =
        new CaptchaSiteverifyClient(
            new UrlConnectionTransport(),
            URI.create("http://127.0.0.1:1/siteverify"),
            "secreta-falsa".getBytes(StandardCharsets.UTF_8));
    CaptchaInterceptor interceptor =
        new CaptchaInterceptor(down, "x-captcha-token", GuardianMode.ENFORCE, null, null, global);
    MockHttpServletRequest request = new MockHttpServletRequest("POST", "/x");
    if (token != null) {
      request.addHeader("x-captcha-token", token);
    }
    MockHttpServletResponse response = new MockHttpServletResponse();
    boolean passed =
        interceptor.preHandle(
            request, response, new HandlerMethod(new Handlers(), Handlers.class.getMethod(method)));
    return passed ? 200 : response.getStatus();
  }

  @Test
  void failModeGlobalYPorHandler() throws Exception {
    assertThat(status(CaptchaFailMode.CLOSED, "plain", "t")).isEqualTo(503);
    assertThat(status(CaptchaFailMode.OPEN, "plain", "t")).isEqualTo(200);
    assertThat(status(CaptchaFailMode.CLOSED, "open", "t")).isEqualTo(200);
    assertThat(status(CaptchaFailMode.OPEN, "plain", null)).isEqualTo(403);
  }

  @Test
  void unFailModeDesconocidoNoSeAcepta() {
    assertThatThrownBy(() -> CaptchaInterceptor.parseFailMode("abierto"))
        .isInstanceOf(IllegalArgumentException.class);
    assertThat(CaptchaInterceptor.parseFailMode("")).isEqualTo(CaptchaFailMode.CLOSED);
  }
}
