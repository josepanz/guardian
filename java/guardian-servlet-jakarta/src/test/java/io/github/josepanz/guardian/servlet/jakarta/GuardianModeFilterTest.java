package io.github.josepanz.guardian.servlet.jakarta;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.github.josepanz.guardian.core.GuardianException;
import io.github.josepanz.guardian.core.mode.GuardianEvent;
import io.github.josepanz.guardian.core.mode.GuardianMode;
import io.github.josepanz.guardian.core.pipeline.Credential;
import io.github.josepanz.guardian.core.pipeline.CredentialPipeline;
import io.github.josepanz.guardian.core.pipeline.CredentialType;
import io.github.josepanz.guardian.core.pipeline.CredentialVerifier;
import io.github.josepanz.guardian.core.pipeline.DefaultPrincipalResolver;
import io.github.josepanz.guardian.core.pipeline.Extractors;
import io.github.josepanz.guardian.core.pipeline.VerifiedCredential;
import jakarta.servlet.DispatcherType;
import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Collections;
import java.util.EnumSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import org.eclipse.jetty.server.Server;
import org.eclipse.jetty.server.ServerConnector;
import org.eclipse.jetty.servlet.FilterHolder;
import org.eclipse.jetty.servlet.ServletContextHandler;
import org.eclipse.jetty.servlet.ServletHolder;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

/** Modo OFF / SHADOW / ENFORCE y clientes permitidos por patron de ruta. */
class GuardianModeFilterTest {

  private final List<GuardianEvent> events = new CopyOnWriteArrayList<GuardianEvent>();
  private Server jetty;
  private int port;

  @AfterEach
  void tearDown() throws Exception {
    if (jetty != null) {
      jetty.stop();
    }
  }

  private static CredentialPipeline pipeline() {
    CredentialVerifier verifier =
        new CredentialVerifier() {
          @Override
          public String type() {
            return CredentialType.API_KEY;
          }

          @Override
          public VerifiedCredential verify(Credential credential, long now) {
            String id = new String(credential.value(), StandardCharsets.UTF_8);
            if ("bad".equals(id)) {
              throw new GuardianException("INVALID_CREDENTIAL", "secreto-interno");
            }
            if ("boom".equals(id)) {
              throw new IllegalStateException("boom");
            }
            Map<String, Object> a = new LinkedHashMap<String, Object>();
            a.put("sub", id);
            a.put("client_id", id);
            a.put("scope", "orders:read");
            return new VerifiedCredential(CredentialType.API_KEY, a);
          }
        };
    return new CredentialPipeline(
        Collections.singletonList(Extractors.apiKey("x-api-key")),
        Collections.singletonList(verifier),
        new DefaultPrincipalResolver());
  }

  private void start(GuardianFilter.Builder b) throws Exception {
    GuardianFilter filter = b.eventLog(events::add).build();
    ServletContextHandler ctx = new ServletContextHandler();
    ctx.addFilter(new FilterHolder(filter), "/*", EnumSet.of(DispatcherType.REQUEST));
    ctx.addServlet(
        new ServletHolder(
            new HttpServlet() {
              @Override
              protected void service(HttpServletRequest req, HttpServletResponse res)
                  throws IOException {
                if (req.getRequestURI().equals("/crash")) {
                  throw new IllegalStateException("app");
                }
                io.github.josepanz.guardian.core.pipeline.Principal p =
                    GuardianAttributes.principal(req);
                res.getWriter().print(p == null ? "anon" : p.clientId());
              }
            }),
        "/*");
    jetty = new Server();
    ServerConnector c = new ServerConnector(jetty);
    c.setHost("127.0.0.1");
    jetty.addConnector(c);
    jetty.setHandler(ctx);
    jetty.start();
    port = c.getLocalPort();
  }

  private String[] get(String path, String key) throws Exception {
    HttpURLConnection c =
        (HttpURLConnection) new URL("http://127.0.0.1:" + port + path).openConnection();
    if (key != null) {
      c.setRequestProperty("x-api-key", key);
    }
    int status = c.getResponseCode();
    java.io.InputStream in = status >= 400 ? c.getErrorStream() : c.getInputStream();
    String body = "";
    if (in != null) {
      java.io.ByteArrayOutputStream o = new java.io.ByteArrayOutputStream();
      byte[] buf = new byte[256];
      int n;
      while ((n = in.read(buf)) > 0) {
        o.write(buf, 0, n);
      }
      body = new String(o.toByteArray(), StandardCharsets.UTF_8);
    }
    return new String[] {String.valueOf(status), body};
  }

  private static GuardianFilter.Builder base() {
    return GuardianFilter.builder(pipeline());
  }

  @Test
  void enforceByDefaultKeepsTheOldBehaviour() throws Exception {
    start(base());
    assertThat(get("/x", null)[0]).isEqualTo("401");
    assertThat(get("/x", "bad")[0]).isEqualTo("401");
    String[] ok = get("/x", "svc-a");
    assertThat(ok).containsExactly("200", "svc-a");
    assertThat(events).isEmpty();
  }

  @Test
  void allowedClientsPerPatternEnforce() throws Exception {
    start(
        base()
            .allowClients("/only-a/**", Arrays.asList("svc-a"))
            .allowClients("/nobody", Collections.<String>emptyList()));
    assertThat(get("/only-a/1", "svc-a")).containsExactly("200", "svc-a");
    String[] denied = get("/only-a/1", "svc-b");
    assertThat(denied[0]).isEqualTo("403");
    assertThat(denied[1]).isEqualTo("{\"error\":\"forbidden\"}");
    assertThat(get("/nobody", "svc-a")[0]).isEqualTo("403");
    assertThat(get("/otra", "svc-b")[0]).isEqualTo("200");
  }

  @Test
  void shadowNeverBlocksAndLogsWithoutSecrets() throws Exception {
    start(base().mode(GuardianMode.SHADOW).allowClients("/only-a", Arrays.asList("svc-a")));
    assertThat(get("/x", null)).containsExactly("200", "anon");
    assertThat(get("/x", "bad")).containsExactly("200", "anon");
    assertThat(get("/only-a", "svc-b")).containsExactly("200", "svc-b");
    assertThat(get("/x", "svc-a")).containsExactly("200", "svc-a");
    assertThat(get("/x", "boom")).containsExactly("200", "anon");
    assertThat(events).hasSize(5);
    assertThat(events.get(0).reason()).isEqualTo("NO_CREDENTIALS");
    assertThat(events.get(0).status()).isEqualTo(401);
    assertThat(events.get(1).reason()).isEqualTo("INVALID_CREDENTIAL");
    assertThat(events.get(2).check()).isEqualTo(GuardianEvent.Check.ALLOWED_CLIENTS);
    assertThat(events.get(2).clientId()).isEqualTo("svc-b");
    assertThat(events.get(2).route()).isEqualTo("GET /only-a");
    assertThat(events.get(3).denied()).isFalse();
    assertThat(events.get(4).reason()).isEqualTo("INTERNAL_ERROR");
    for (GuardianEvent e : events) {
      assertThat(e.toJson()).doesNotContain("secreto-interno");
    }
  }

  @Test
  void shadowDoesNotSwallowApplicationErrors() throws Exception {
    start(base().mode(GuardianMode.SHADOW));
    assertThat(get("/crash", "svc-a")[0]).isEqualTo("500");
    assertThat(events).hasSize(1); // solo el allow del filtro; sin evento de error falso
  }

  @Test
  void offDoesNotVerifyNorExposePrincipal() throws Exception {
    start(base().mode(GuardianMode.OFF).allowClients("/x", Collections.<String>emptyList()));
    assertThat(get("/x", "svc-a")).containsExactly("200", "anon");
    assertThat(events).isEmpty();
  }

  @Test
  void modePerPatternOverridesTheDefault() throws Exception {
    start(base().mode("/legacy/**", GuardianMode.SHADOW).mode("/free", GuardianMode.OFF));
    assertThat(get("/legacy/a", null)[0]).isEqualTo("200");
    assertThat(get("/free", null)[0]).isEqualTo("200");
    assertThat(get("/strict", null)[0]).isEqualTo("401");
    assertThat(events).hasSize(1);
  }

  @Test
  void invalidConfigurationFailsAtBuild() {
    assertThatThrownBy(() -> base().mode(null)).hasMessage("GUARDIAN_MODE_INVALID");
    assertThatThrownBy(() -> base().mode("/a", null)).hasMessage("GUARDIAN_MODE_INVALID");
    assertThatThrownBy(() -> base().allowClients("/a", Arrays.asList("ok", "")))
        .hasMessage("GUARDIAN_ALLOWED_CLIENTS_INVALID");
    assertThatThrownBy(() -> base().allowClients("/a", null))
        .hasMessage("GUARDIAN_ALLOWED_CLIENTS_INVALID");
    assertThatThrownBy(() -> base().eventLog(null)).isInstanceOf(IllegalArgumentException.class);
  }
}
