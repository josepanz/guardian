package io.github.josepanz.guardian.spring.boot2;

import io.github.josepanz.guardian.core.mode.GuardianEventLog;
import io.github.josepanz.guardian.core.mode.GuardianMode;
import io.github.josepanz.guardian.core.pipeline.CredentialPipeline;
import java.time.Clock;
import org.springframework.beans.factory.ObjectProvider;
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
import org.springframework.security.config.annotation.method.configuration.EnableGlobalMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.ExpressionUrlAuthorizationConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;
import org.springframework.web.servlet.config.annotation.InterceptorRegistry;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;

/**
 * Integración con Spring Security (Boot 2.7): provider, filtro, converter de authorities y una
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
      GuardianProperties props,
      ObjectProvider<GuardianEventLog> log) {
    return new GuardianAuthenticationFilter(
        pipeline,
        provider,
        entryPoint,
        props.getMaxBodyBytes(),
        props.resolveMode(),
        log.getIfAvailable(GuardianEventLog::jul));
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
  public GuardianAuthz guardianAuthz(
      GuardianProperties props, ObjectProvider<GuardianEventLog> log) {
    return new GuardianAuthz(props.resolveMode(), log.getIfAvailable(GuardianEventLog::jul));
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
    http.csrf()
        .disable() // API stateless con credenciales por header: sin cookies no hay CSRF
        .sessionManagement()
        .sessionCreationPolicy(SessionCreationPolicy.STATELESS)
        .and()
        .exceptionHandling()
        .authenticationEntryPoint(entryPoint)
        .and()
        .addFilterBefore(filter, UsernamePasswordAuthenticationFilter.class);
    ExpressionUrlAuthorizationConfigurer<HttpSecurity>.ExpressionInterceptUrlRegistry rules =
        http.authorizeRequests();
    rules.antMatchers(open).permitAll();
    // off/shadow nunca rechazan: sin principal la request sigue (fallo cerrado solo en enforce)
    if (props.resolveMode() == GuardianMode.ENFORCE) {
      rules.anyRequest().authenticated();
    } else {
      rules.anyRequest().permitAll();
    }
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
  @EnableGlobalMethodSecurity(prePostEnabled = true)
  static class MethodSecurity {}

  /** Registro del interceptor de step-up cuando hay Spring MVC. */
  @Configuration(proxyBeanMethods = false)
  @ConditionalOnClass(WebMvcConfigurer.class)
  static class StepUpMvc implements WebMvcConfigurer {
    @Autowired private Clock clock;
    @Autowired private GuardianProperties props;
    @Autowired private ObjectProvider<GuardianEventLog> log;

    @Override
    public void addInterceptors(InterceptorRegistry registry) {
      GuardianMode mode = props.resolveMode();
      GuardianEventLog sink = log.getIfAvailable(GuardianEventLog::jul);
      registry.addInterceptor(new StepUpInterceptor(clock, mode, sink));
      registry.addInterceptor(new AllowedClientsInterceptor(mode, sink));
    }
  }
}
