package io.github.josepanz.guardian.servlet.jakarta;

import io.github.josepanz.guardian.core.GuardianException;
import io.github.josepanz.guardian.core.pipeline.CredentialPipeline;
import io.github.josepanz.guardian.core.pipeline.CredentialRequest;
import io.github.josepanz.guardian.core.pipeline.Permissions;
import io.github.josepanz.guardian.core.pipeline.Principal;
import io.github.josepanz.guardian.core.pipeline.StepUp;
import jakarta.servlet.Filter;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.ServletRequest;
import jakarta.servlet.ServletResponse;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletRequestWrapper;
import jakarta.servlet.http.HttpServletResponse;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Enumeration;
import java.util.List;
import java.util.function.Supplier;
import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * Filtro de autenticación y autorización (adapter del {@link CredentialPipeline} al contenedor).
 * Fallo cerrado: toda ruta no declarada pública exige credencial; un rechazo es 401 genérico (sin
 * motivo en el cuerpo), 403 por scope o permiso faltante, 503 si el emisor o el store de nonces no
 * responden, 413 si el cuerpo GRS-1 excede el tope y 500 ante un error inesperado. Los motivos
 * ({@code code}) solo van al log, sin secretos. Con éxito fija el {@link Principal} como atributo y
 * como {@code getUserPrincipal()}; {@code isUserInRole} responde por scopes y permisos.
 */
public final class GuardianFilter implements Filter {

  private static final Logger LOG = Logger.getLogger(GuardianFilter.class.getName());

  private final CredentialPipeline pipeline;
  private final List<Rule> rules;
  private final List<String> publicPaths;
  private final int maxBodyBytes;
  private final Clock clock;

  private GuardianFilter(Builder b) {
    this.pipeline = b.pipeline;
    this.rules = Collections.unmodifiableList(new ArrayList<Rule>(b.rules));
    this.publicPaths = Collections.unmodifiableList(new ArrayList<String>(b.publicPaths));
    this.maxBodyBytes = b.maxBodyBytes;
    this.clock = b.clock;
  }

  /**
   * Inicia un builder.
   *
   * @param pipeline pipeline de credenciales
   * @return builder
   */
  public static Builder builder(CredentialPipeline pipeline) {
    return new Builder(pipeline);
  }

  /** Requisitos de autorización para un patrón de ruta. */
  public static final class Rule {
    private final String pattern;
    private final List<String> scopes;
    private final List<String> permissions;
    private final String minAcr;
    private final Long maxAge;

    Rule(
        String pattern, List<String> scopes, List<String> permissions, String minAcr, Long maxAge) {
      this.pattern = pattern;
      this.scopes = scopes;
      this.permissions = permissions;
      this.minAcr = minAcr;
      this.maxAge = maxAge;
    }
  }

  /** Builder del filtro. */
  public static final class Builder {
    private final CredentialPipeline pipeline;
    private final List<Rule> rules = new ArrayList<Rule>();
    private final List<String> publicPaths = new ArrayList<String>();
    private int maxBodyBytes = 1 << 20;
    private Clock clock = Clock.systemUTC();

    Builder(CredentialPipeline pipeline) {
      if (pipeline == null) {
        throw new IllegalArgumentException("pipeline es obligatorio");
      }
      this.pipeline = pipeline;
    }

    /**
     * Declara una ruta pública (sin credencial). {@code /x/**} cubre el prefijo; otro valor es
     * exacto.
     *
     * @param pattern patrón de ruta (sin context path)
     * @return este builder
     */
    public Builder publicPath(String pattern) {
      publicPaths.add(pattern);
      return this;
    }

    /**
     * Exige scopes, permisos y/o step-up en las rutas que coinciden (gana la primera regla).
     *
     * @param pattern patrón de ruta
     * @param scopes scopes requeridos (todos)
     * @param permissions permisos requeridos (todos)
     * @param minAcr {@code acr} mínimo o {@code null}
     * @param maxAgeSeconds antigüedad máxima de la autenticación o {@code null}
     * @return este builder
     */
    public Builder require(
        String pattern,
        List<String> scopes,
        List<String> permissions,
        String minAcr,
        Long maxAgeSeconds) {
      rules.add(new Rule(pattern, scopes, permissions, minAcr, maxAgeSeconds));
      return this;
    }

    /**
     * Tope del cuerpo que se lee para GRS-1.
     *
     * @param bytes máximo en bytes
     * @return este builder
     */
    public Builder maxBodyBytes(int bytes) {
      this.maxBodyBytes = bytes;
      return this;
    }

    /**
     * Reloj (tests).
     *
     * @param clock reloj
     * @return este builder
     */
    public Builder clock(Clock clock) {
      this.clock = clock;
      return this;
    }

    /**
     * Construye el filtro.
     *
     * @return filtro
     */
    public GuardianFilter build() {
      return new GuardianFilter(this);
    }
  }

  @Override
  public void doFilter(ServletRequest req, ServletResponse res, FilterChain chain)
      throws IOException, ServletException {
    if (!(req instanceof HttpServletRequest) || !(res instanceof HttpServletResponse)) {
      throw new ServletException("GuardianFilter solo soporta HTTP");
    }
    HttpServletRequest request = (HttpServletRequest) req;
    HttpServletResponse response = (HttpServletResponse) res;
    String path = pathOf(request);
    if (matchesAny(publicPaths, path)) {
      chain.doFilter(request, response);
      return;
    }
    HttpServletRequest effective = request;
    try {
      final String authz = request.getHeader("Authorization");
      if (authz != null && authz.startsWith("GRS1-")) {
        effective = new CachedBodyRequest(request, readBody(request));
      }
      Principal principal =
          pipeline.authenticate(toCredentialRequest(effective), clock.millis() / 1000L);
      Rule rule = ruleFor(path);
      if (rule != null) {
        if (!Permissions.coversAll(principal.scopes(), rule.scopes)
            || !Permissions.coversAll(principal.permissions(), rule.permissions)) {
          deny(response, 403, "forbidden", null);
          return;
        }
        String challenge =
            StepUp.challengeIfInsufficient(
                principal, rule.minAcr, rule.maxAge, clock.millis() / 1000L);
        if (challenge != null) {
          deny(response, 401, "insufficient_user_authentication", challenge);
          return;
        }
      }
      effective.setAttribute(GuardianAttributes.PRINCIPAL, principal);
      effective.setAttribute(GuardianAttributes.SCOPES, principal.scopes());
      effective.setAttribute(GuardianAttributes.PERMISSIONS, principal.permissions());
      chain.doFilter(new PrincipalRequest(effective, principal), response);
    } catch (GuardianException e) {
      LOG.log(Level.FINE, "rechazo guardian: {0}", e.getCode());
      if ("BODY_TOO_LARGE".equals(e.getCode())) {
        deny(response, 413, "payload_too_large", null);
      } else if (CredentialPipeline.isUnavailable(e)) {
        deny(response, 503, "service_unavailable", null);
      } else {
        deny(response, 401, "unauthorized", "Bearer");
      }
    } catch (RuntimeException e) {
      LOG.log(Level.SEVERE, "error inesperado en GuardianFilter: {0}", e.getClass().getName());
      deny(response, 500, "server_error", null);
    }
  }

  private Rule ruleFor(String path) {
    for (Rule r : rules) {
      if (matches(r.pattern, path)) {
        return r;
      }
    }
    return null;
  }

  private static boolean matchesAny(List<String> patterns, String path) {
    for (String p : patterns) {
      if (matches(p, path)) {
        return true;
      }
    }
    return false;
  }

  private static boolean matches(String pattern, String path) {
    if (pattern.endsWith("/**")) {
      String prefix = pattern.substring(0, pattern.length() - 3);
      return path.equals(prefix) || path.startsWith(prefix + "/");
    }
    return pattern.equals(path);
  }

  private static String pathOf(HttpServletRequest r) {
    String uri = r.getRequestURI();
    String ctx = r.getContextPath();
    return ctx != null && !ctx.isEmpty() && uri.startsWith(ctx) ? uri.substring(ctx.length()) : uri;
  }

  private CredentialRequest toCredentialRequest(final HttpServletRequest r) {
    List<String[]> headers = new ArrayList<String[]>();
    Enumeration<String> names = r.getHeaderNames();
    while (names != null && names.hasMoreElements()) {
      String n = names.nextElement();
      Enumeration<String> values = r.getHeaders(n);
      while (values.hasMoreElements()) {
        headers.add(new String[] {n, values.nextElement()});
      }
    }
    String target =
        r.getRequestURI() + (r.getQueryString() == null ? "" : "?" + r.getQueryString());
    Supplier<byte[]> body =
        new Supplier<byte[]>() {
          @Override
          public byte[] get() {
            try {
              return readAll(r.getInputStream(), maxBodyBytes);
            } catch (IOException e) {
              return null;
            }
          }
        };
    return new CredentialRequest(r.getMethod(), target, headers, body, r.getRemoteAddr());
  }

  private byte[] readBody(HttpServletRequest r) throws IOException {
    return readAll(r.getInputStream(), maxBodyBytes);
  }

  private static byte[] readAll(InputStream in, int max) throws IOException {
    ByteArrayOutputStream out = new ByteArrayOutputStream();
    byte[] buf = new byte[4096];
    int n;
    while ((n = in.read(buf)) > 0) {
      if (out.size() + n > max) {
        throw new GuardianException("BODY_TOO_LARGE");
      }
      out.write(buf, 0, n);
    }
    return out.toByteArray();
  }

  private static void deny(HttpServletResponse res, int status, String error, String challenge)
      throws IOException {
    if (res.isCommitted()) {
      return;
    }
    res.setStatus(status);
    res.setHeader("Cache-Control", "no-store");
    if (challenge != null) {
      res.setHeader("WWW-Authenticate", challenge);
    }
    res.setContentType("application/json");
    res.setCharacterEncoding("UTF-8");
    res.getOutputStream().write(("{\"error\":\"" + error + "\"}").getBytes(StandardCharsets.UTF_8));
  }

  /** Expone el principal por la API estándar de seguridad del servlet. */
  private static final class PrincipalRequest extends HttpServletRequestWrapper {
    private final Principal principal;
    private final java.security.Principal jdkPrincipal;

    PrincipalRequest(HttpServletRequest request, final Principal principal) {
      super(request);
      this.principal = principal;
      this.jdkPrincipal =
          new java.security.Principal() {
            @Override
            public String getName() {
              return principal.subject();
            }

            @Override
            public String toString() {
              return principal.toString();
            }
          };
    }

    @Override
    public java.security.Principal getUserPrincipal() {
      return jdkPrincipal;
    }

    @Override
    public boolean isUserInRole(String role) {
      return principal.hasScope(role) || principal.hasPermission(role);
    }
  }
}
