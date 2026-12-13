package com.example.plain;

import io.github.josepanz.guardian.core.credverify.RemoteCredentialClient;
import io.github.josepanz.guardian.core.credverify.RemoteCredentialVerifier;
import io.github.josepanz.guardian.core.feed.RevocationFeed;
import io.github.josepanz.guardian.core.http.UrlConnectionTransport;
import io.github.josepanz.guardian.core.pipeline.CredentialExtractor;
import io.github.josepanz.guardian.core.pipeline.CredentialPipeline;
import io.github.josepanz.guardian.core.pipeline.CredentialVerifier;
import io.github.josepanz.guardian.core.pipeline.DefaultPrincipalResolver;
import io.github.josepanz.guardian.core.pipeline.Extractors;
import io.github.josepanz.guardian.core.pipeline.Principal;
import io.github.josepanz.guardian.servlet.javax.GuardianAttributes;
import io.github.josepanz.guardian.servlet.javax.GuardianFilter;
import java.io.IOException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.util.Arrays;
import java.util.Base64;
import java.util.EnumSet;
import java.util.function.Supplier;
import javax.servlet.DispatcherType;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import org.eclipse.jetty.server.Server;
import org.eclipse.jetty.servlet.FilterHolder;
import org.eclipse.jetty.servlet.ServletContextHandler;
import org.eclipse.jetty.servlet.ServletHolder;

/**
 * Verificación remota de credenciales (API key GAK-1, Basic gcs1_ y firma GRS-1): el servicio no
 * conoce master keys ni secretos; delega en {@code POST /v1/credentials/verify} del auth-server y
 * mantiene un feed de revocaciones que invalida la caché. Java 8, servlet javax, sin Spring.
 */
public final class RemoteServerMain {

  public static void main(String[] args) throws Exception {
    final String validatorId = required("GUARDIAN_VALIDATOR_ID");
    final String validatorSecret = required("GUARDIAN_VALIDATOR_SECRET");
    String verifyUrl = env("GUARDIAN_VERIFY_URL", "http://localhost:3000/v1/credentials/verify");

    // Credencial del propio servicio ante el auth-server (API Client con scope credentials:verify).
    Supplier<String> authorization =
        () ->
            "Basic "
                + Base64.getEncoder()
                    .encodeToString(
                        (validatorId + ":" + validatorSecret).getBytes(StandardCharsets.UTF_8));

    // allowInsecureHttp=true solo porque la URL por defecto es http://localhost: en producción, https.
    RemoteCredentialClient client =
        new RemoteCredentialClient(
            new UrlConnectionTransport(5000, 5000, 256 * 1024, true),
            URI.create(verifyUrl),
            authorization,
            60, // caché positiva de api_key y basic (máximo 60 s); grs1 nunca se cachea
            true,
            Clock.systemUTC());

    // Feed de revocaciones: SSE con polling de respaldo; invalida la caché del cliente al instante.
    RevocationFeed feed =
        RevocationFeed.builder(URI.create(verifyUrl.replaceFirst("/verify$", "/revocations")), authorization)
            .target(client)
            .allowInsecureHttp(true)
            .build();
    feed.start();

    CredentialPipeline pipeline =
        new CredentialPipeline(
            Arrays.<CredentialExtractor>asList(
                Extractors.apiKey("x-api-key"), Extractors.basic(), Extractors.grs1()),
            Arrays.<CredentialVerifier>asList(
                RemoteCredentialVerifier.apiKey(client, "gdn"),
                RemoteCredentialVerifier.basic(client),
                RemoteCredentialVerifier.grs1(client)),
            new DefaultPrincipalResolver());

    GuardianFilter filter =
        GuardianFilter.builder(pipeline)
            .publicPath("/health")
            .require(
                "/exports/**",
                Arrays.asList("exports:read"),
                java.util.Collections.<String>emptyList(),
                null,
                null)
            .build();

    ServletContextHandler ctx = new ServletContextHandler();
    ctx.addFilter(new FilterHolder(filter), "/*", EnumSet.of(DispatcherType.REQUEST));
    ctx.addServlet(new ServletHolder(new ExportsServlet()), "/*");

    Server server = new Server(8083);
    server.setHandler(ctx);
    Runtime.getRuntime().addShutdownHook(new Thread(feed::close));
    server.start();
    System.out.println("Escuchando en http://localhost:8083 (GET /exports con x-api-key, Basic o GRS-1)");
    server.join();
  }

  static final class ExportsServlet extends HttpServlet {
    private static final long serialVersionUID = 1L;

    @Override
    protected void doGet(HttpServletRequest req, HttpServletResponse res) throws IOException {
      Principal p = GuardianAttributes.principal(req);
      res.setContentType("application/json");
      res.getWriter()
          .print("{\"client\":\"" + (p == null ? "anonymous" : p.clientId()) + "\"}");
    }
  }

  private static String required(String name) {
    String v = System.getenv(name);
    if (v == null || v.isEmpty()) {
      throw new IllegalStateException("Definí " + name);
    }
    return v;
  }

  private static String env(String name, String fallback) {
    String v = System.getenv(name);
    return v == null || v.isEmpty() ? fallback : v;
  }

  private RemoteServerMain() {}
}
