package io.github.josepanz.guardian.spring.boot2;

import io.github.josepanz.guardian.core.captcha.CaptchaSiteverifyClient;
import io.github.josepanz.guardian.core.http.HttpTransport;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import org.springframework.boot.autoconfigure.AutoConfigureAfter;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.web.servlet.config.annotation.InterceptorRegistry;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;

/** Guard de captcha para Spring MVC, activo solo con {@code guardian.captcha.siteverify-url}. */
@Configuration(proxyBeanMethods = false)
@ConditionalOnClass(WebMvcConfigurer.class)
@ConditionalOnProperty(
    prefix = "guardian.captcha",
    name = {"siteverify-url", "secret"})
@AutoConfigureAfter(GuardianAutoConfiguration.class)
@EnableConfigurationProperties(GuardianProperties.class)
public class GuardianMvcAutoConfiguration {

  @Bean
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
      final CaptchaSiteverifyClient client, final GuardianProperties p) {
    return new WebMvcConfigurer() {
      @Override
      public void addInterceptors(InterceptorRegistry registry) {
        registry.addInterceptor(new CaptchaInterceptor(client, p.getCaptcha().getHeader()));
      }
    };
  }
}
