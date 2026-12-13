package com.example.plain;

import io.github.josepanz.guardian.core.http.UrlConnectionTransport;
import io.github.josepanz.guardian.core.jwks.RemoteJwkSource;
import io.github.josepanz.guardian.core.pipeline.BearerCredentialVerifier;
import io.github.josepanz.guardian.core.pipeline.CredentialPipeline;
import io.github.josepanz.guardian.core.pipeline.CredentialVerifier;
import io.github.josepanz.guardian.core.pipeline.DefaultPrincipalResolver;
import io.github.josepanz.guardian.core.pipeline.Extractors;
import io.github.josepanz.guardian.core.pipeline.Principal;
import io.github.josepanz.guardian.servlet.jakarta.GuardianAttributes;
import io.github.josepanz.guardian.servlet.jakarta.GuardianFilter;
import jakarta.servlet.DispatcherType;
import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.net.URI;
import java.time.Clock;
import java.time.Duration;
import java.util.Arrays;
import java.util.Collections;
import java.util.EnumSet;
import org.eclipse.jetty.server.Server;
import org.eclipse.jetty.servlet.FilterHolder;
import org.eclipse.jetty.servlet.ServletContextHandler;
import org.eclipse.jetty.servlet.ServletHolder;

/** Java 11+: Jetty 11 embebido con el GuardianFilter de servlet jakarta, sin Spring. */
public final class JakartaServerMain {

  public static void main(String[] args) throws Exception {
    String issuer = env("GUARDIAN_ISSUER", "http://localhost:3000");
    String audience = env("GUARDIAN_AUDIENCE", "api://example");
    String jwksUri = env("GUARDIAN_JWKS_URI", "http://localhost:3000/.well-known/jwks.json");

    // allowInsecureHttp=true solo porque la JWKS por defecto es http://localhost: en producción, https.
    RemoteJwkSource jwks =
        new RemoteJwkSource(
            new UrlConnectionTransport(5000, 5000, 1 << 20, true),
            URI.create(jwksUri),
            Duration.ofMinutes(5),
            Duration.ofSeconds(30),
            Clock.systemUTC());
    CredentialPipeline pipeline =
        new CredentialPipeline(
            Arrays.asList(Extractors.bearer()),
            Arrays.<CredentialVerifier>asList(
                new BearerCredentialVerifier(jwks, issuer, audience, 0, null)),
            new DefaultPrincipalResolver());

    GuardianFilter filter =
        GuardianFilter.builder(pipeline)
            .publicPath("/health")
            .require(
                "/items/**",
                Arrays.asList("items:read"),
                Collections.<String>emptyList(),
                null,
                null)
            .require(
                "/transfers/**",
                Collections.<String>emptyList(),
                Arrays.asList("transfers:create"),
                "urn:guardian:acr:2", // step-up: exige MFA
                300L) // autenticación de menos de 5 minutos
            .build();

    ServletContextHandler ctx = new ServletContextHandler();
    ctx.addFilter(new FilterHolder(filter), "/*", EnumSet.of(DispatcherType.REQUEST));
    ctx.addServlet(new ServletHolder(new WhoAmIServlet()), "/*");

    Server server = new Server(8084);
    server.setHandler(ctx);
    server.start();
    System.out.println("Escuchando en http://localhost:8084 (GET /items con Bearer)");
    server.join();
  }

  static final class WhoAmIServlet extends HttpServlet {
    private static final long serialVersionUID = 1L;

    @Override
    protected void doGet(HttpServletRequest req, HttpServletResponse res) throws IOException {
      Principal p = GuardianAttributes.principal(req);
      res.setContentType("application/json");
      res.getWriter().print("{\"subject\":\"" + (p == null ? "anonymous" : p.subject()) + "\"}");
    }
  }

  private static String env(String name, String fallback) {
    String v = System.getenv(name);
    return v == null || v.isEmpty() ? fallback : v;
  }

  private JakartaServerMain() {}
}
