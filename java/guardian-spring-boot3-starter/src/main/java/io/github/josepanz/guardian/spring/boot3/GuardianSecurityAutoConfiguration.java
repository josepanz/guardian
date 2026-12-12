package io.github.josepanz.guardian.spring.boot3;

import io.github.josepanz.guardian.core.pipeline.CredentialPipeline;
import java.time.Clock;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.autoconfigure.AutoConfigureAfter;
import org.springframework.boot.autoconfigure.AutoConfigureBefore;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.autoconfigure.security.servlet.SecurityAutoConfiguration;
import org.springframework.boot.autoconfigure.security.servlet.UserDetailsServiceAutoConfiguration;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;
import org.springframework.web.servlet.config.annotation.InterceptorRegistry;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;

/**
 * Integración con Spring Security (Boot 3.x): provider, filtro, converter de authorities y una
 * cadena por defecto stateless con deny por defecto ({@code anyRequest().authenticated()}). Si la
 * aplicación define su propio {@link SecurityFilterChain}, el starter no impone la suya: usa los
 * beans {@link GuardianAuthenticationFilter} y {@link GuardianAuthenticationEntryPoint}.
 */
@Configuration(proxyBeanMethods = false)
@ConditionalOnClass({SecurityFilterChain.class, HttpSecurity.class})
@ConditionalOnBean(CredentialPipeline.class)
@AutoConfigureAfter(GuardianAutoConfiguration.class)
@AutoConfigureBefore({SecurityAutoConfiguration.class, UserDetailsServiceAutoConfiguration.class})
public class GuardianSecurityAutoConfiguration {

  @Bean
  @ConditionalOnMissingBean
  public GuardianAuthoritiesConverter guardianAuthoritiesConverter() {
    return new GuardianAuthoritiesConverter();
  }

  @Bean
  @ConditionalOnMissingBean
  public GuardianAuthenticationProvider guardianAuthenticationProvider(
      CredentialPipeline pipeline, GuardianAuthoritiesConverter converter, Clock clock) {
    return new GuardianAuthenticationProvider(pipeline, converter, clock);
  }

  @Bean
  @ConditionalOnMissingBean
  public GuardianAuthenticationEntryPoint guardianAuthenticationEntryPoint() {
    return new GuardianAuthenticationEntryPoint();
  }

  @Bean
  @ConditionalOnMissingBean
  public GuardianAuthenticationFilter guardianAuthenticationFilter(
      CredentialPipeline pipeline,
      GuardianAuthenticationProvider provider,
      GuardianAuthenticationEntryPoint entryPoint,
      GuardianProperties props) {
    return new GuardianAuthenticationFilter(
        pipeline, provider, entryPoint, props.getMaxBodyBytes());
  }

  /** El filtro vive solo dentro de la cadena de seguridad: se evita el registro duplicado. */
  @Bean
  public FilterRegistrationBean<GuardianAuthenticationFilter> guardianFilterRegistration(
      GuardianAuthenticationFilter filter) {
    FilterRegistrationBean<GuardianAuthenticationFilter> reg =
        new FilterRegistrationBean<GuardianAuthenticationFilter>(filter);
    reg.setEnabled(false);
    return reg;
  }

  @Bean(name = "guardianAuthz")
  @ConditionalOnMissingBean
  public GuardianAuthz guardianAuthz() {
    return new GuardianAuthz();
  }

  @Bean
  @ConditionalOnMissingBean(SecurityFilterChain.class)
  public SecurityFilterChain guardianSecurityFilterChain(
      HttpSecurity http,
      GuardianAuthenticationFilter filter,
      GuardianAuthenticationEntryPoint entryPoint,
      GuardianProperties props)
      throws Exception {
    String[] open = props.getSecurity().getPublicPaths().toArray(new String[0]);
    http.csrf(
            c -> c.disable()) // API stateless con credenciales por header: sin cookies no hay CSRF
        .sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
        .exceptionHandling(e -> e.authenticationEntryPoint(entryPoint))
        .authorizeHttpRequests(
            a -> {
              if (open.length > 0) {
                a.requestMatchers(open).permitAll();
              }
              a.anyRequest().authenticated();
            })
        .addFilterBefore(filter, UsernamePasswordAuthenticationFilter.class);
    return http.build();
  }

  /**
   * Activa {@code @PreAuthorize}; se puede apagar con {@code
   * guardian.security.method-security=false}.
   */
  @Configuration(proxyBeanMethods = false)
  @ConditionalOnProperty(
      prefix = "guardian.security",
      name = "method-security",
      havingValue = "true",
      matchIfMissing = true)
  @EnableMethodSecurity
  static class MethodSecurity {}

  /** Registro del interceptor de step-up cuando hay Spring MVC. */
  @Configuration(proxyBeanMethods = false)
  @ConditionalOnClass(WebMvcConfigurer.class)
  static class StepUpMvc implements WebMvcConfigurer {
    @Autowired private Clock clock;

    @Override
    public void addInterceptors(InterceptorRegistry registry) {
      registry.addInterceptor(new StepUpInterceptor(clock));
    }
  }
}
