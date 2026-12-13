package com.example.plain;

import io.github.josepanz.guardian.core.http.UrlConnectionTransport;
import io.github.josepanz.guardian.core.jwks.RemoteJwkSource;
import io.github.josepanz.guardian.core.pipeline.BearerCredentialVerifier;
import io.github.josepanz.guardian.core.pipeline.CredentialPipeline;
import io.github.josepanz.guardian.core.pipeline.CredentialVerifier;
import io.github.josepanz.guardian.core.pipeline.DefaultPrincipalResolver;
import io.github.josepanz.guardian.core.pipeline.Extractors;
import io.github.josepanz.guardian.servlet.jakarta.GuardianFilter;
import jakarta.servlet.DispatcherType;
import jakarta.servlet.ServletContext;
import jakarta.servlet.ServletContextEvent;
import jakarta.servlet.ServletContextListener;
import java.net.URI;
import java.time.Clock;
import java.time.Duration;
import java.util.Arrays;
import java.util.Collections;
import java.util.EnumSet;

/**
 * Registro en un Tomcat 10+ (o cualquier contenedor) sin Jetty embebido: el GuardianFilter se arma
 * con el builder y se agrega por código. {@code <filter-class>} en el web.xml no sirve porque el
 * contenedor necesita un constructor público sin argumentos y el filtro se crea con {@code
 * GuardianFilter.builder(...)}. Declaralo con {@code <listener>} en el web.xml o con {@code
 * @WebListener}.
 */
public final class GuardianContextListener implements ServletContextListener {

  @Override
  public void contextInitialized(ServletContextEvent event) {
    ServletContext ctx = event.getServletContext();
    RemoteJwkSource jwks =
        new RemoteJwkSource(
            new UrlConnectionTransport(5000, 5000, 1 << 20, false),
            URI.create(System.getenv("GUARDIAN_JWKS_URI")),
            Duration.ofMinutes(5),
            Duration.ofSeconds(30),
            Clock.systemUTC());
    CredentialPipeline pipeline =
        new CredentialPipeline(
            Arrays.asList(Extractors.bearer()),
            Arrays.<CredentialVerifier>asList(
                new BearerCredentialVerifier(
                    jwks, System.getenv("GUARDIAN_ISSUER"), System.getenv("GUARDIAN_AUDIENCE"), 0, null)),
            new DefaultPrincipalResolver());
    GuardianFilter filter =
        GuardianFilter.builder(pipeline)
            .publicPath("/health")
            .require("/items/**", Arrays.asList("items:read"), Collections.<String>emptyList(), null, null)
            .build();
    ctx.addFilter("guardian", filter)
        .addMappingForUrlPatterns(EnumSet.of(DispatcherType.REQUEST), false, "/*");
  }
}
