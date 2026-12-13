package com.example.m2m;

import io.github.josepanz.guardian.spring.boot3.GuardianAuthenticationEntryPoint;
import io.github.josepanz.guardian.spring.boot3.GuardianAuthenticationFilter;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Profile;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;

/**
 * Cadena propia: si la aplicación define un {@link SecurityFilterChain}, el starter no impone la
 * suya y hay que enganchar el filtro y el entry point de guardian a mano.
 */
@Configuration(proxyBeanMethods = false)
@Profile("custom-chain")
public class CustomChainConfig {

  @Bean
  SecurityFilterChain apiChain(
      HttpSecurity http,
      GuardianAuthenticationFilter guardianFilter,
      GuardianAuthenticationEntryPoint entryPoint)
      throws Exception {
    http.csrf(c -> c.disable())
        .sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
        .exceptionHandling(e -> e.authenticationEntryPoint(entryPoint))
        .authorizeHttpRequests(
            a ->
                a.requestMatchers("/actuator/health", "/public/**")
                    .permitAll()
                    .anyRequest()
                    .authenticated())
        .addFilterBefore(guardianFilter, UsernamePasswordAuthenticationFilter.class);
    return http.build();
  }
}
