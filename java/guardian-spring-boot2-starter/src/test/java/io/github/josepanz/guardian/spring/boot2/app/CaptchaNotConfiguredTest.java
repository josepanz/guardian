package io.github.josepanz.guardian.spring.boot2.app;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.josepanz.guardian.spring.boot2.CaptchaInterceptor;
import io.github.josepanz.guardian.spring.boot2.RequireCaptcha;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.web.method.HandlerMethod;

/** Fallo cerrado: un handler con {@code @RequireCaptcha} sin captcha configurado no pasa. */
class CaptchaNotConfiguredTest {

  static class Handlers {
    @RequireCaptcha(action = "login")
    public void protectedByCaptcha() {}

    public void plain() {}
  }

  @Test
  void handlerAnotadoSinCaptchaConfiguradoResponde503() throws Exception {
    CaptchaInterceptor interceptor = new CaptchaInterceptor(null, "x-captcha-token");
    MockHttpServletResponse res = new MockHttpServletResponse();
    boolean pass =
        interceptor.preHandle(
            new MockHttpServletRequest(),
            res,
            new HandlerMethod(new Handlers(), Handlers.class.getMethod("protectedByCaptcha")));
    assertFalse(pass);
    assertEquals(503, res.getStatus());
    assertEquals("{\"error\":\"captcha_not_configured\"}", res.getContentAsString());
  }

  @Test
  void handlerSinAnotacionNoSeAfecta() throws Exception {
    CaptchaInterceptor interceptor = new CaptchaInterceptor(null, "x-captcha-token");
    assertTrue(
        interceptor.preHandle(
            new MockHttpServletRequest(),
            new MockHttpServletResponse(),
            new HandlerMethod(new Handlers(), Handlers.class.getMethod("plain"))));
  }
}
