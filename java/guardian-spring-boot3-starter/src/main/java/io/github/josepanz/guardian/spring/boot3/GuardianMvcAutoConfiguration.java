package io.github.josepanz.guardian.spring.boot3;

import io.github.josepanz.guardian.core.captcha.CaptchaSiteverifyClient;
import io.github.josepanz.guardian.core.http.HttpTransport;
import io.github.josepanz.guardian.core.mode.GuardianEventLog;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.autoconfigure.AutoConfigureAfter;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.web.servlet.config.annotation.InterceptorRegistry;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;

/**
 * Guard de captcha para Spring MVC. El interceptor se registra siempre: si hay un handler con
 * {@code @RequireCaptcha} y faltan {@code guardian.captcha.siteverify-url} o {@code secret}, ese
 * handler responde 503 (fallo cerrado), nunca pasa sin captcha.
 */
@Configuration(proxyBeanMethods = false)
@ConditionalOnClass(WebMvcConfigurer.class)
@AutoConfigureAfter(GuardianAutoConfiguration.class)
@EnableConfigurationProperties(GuardianProperties.class)
public class GuardianMvcAutoConfiguration {

  @Bean
  @ConditionalOnProperty(
      prefix = "guardian.captcha",
      name = {"siteverify-url", "secret"})
  @ConditionalOnMissingBean
  public CaptchaSiteverifyClient guardianCaptchaClient(
      GuardianProperties p, HttpTransport transport) {
    return new CaptchaSiteverifyClient(
        transport,
        URI.create(p.getCaptcha().getSiteverifyUrl()),
        p.getCaptcha().getSecret().getBytes(StandardCharsets.UTF_8));
  }

  @Bean
  public WebMvcConfigurer guardianCaptchaConfigurer(
      final ObjectProvider<CaptchaSiteverifyClient> client,
      final GuardianProperties p,
      final ObjectProvider<GuardianEventLog> log) {
    return new WebMvcConfigurer() {
      @Override
      public void addInterceptors(InterceptorRegistry registry) {
        registry.addInterceptor(
            new CaptchaInterceptor(
                client.getIfAvailable(),
                p.getCaptcha().getHeader(),
                // modo propio del captcha o, si no hay, el global (guardian.mode)
                GuardianProperties.parseMode(
                    p.getCaptcha().getMode(), "guardian.captcha.mode", p.resolveMode()),
                log.getIfAvailable(GuardianEventLog::jul),
                p.getCaptcha().getHostnames(),
                CaptchaInterceptor.parseFailMode(p.getCaptcha().getFailMode())));
      }
    };
  }
}
