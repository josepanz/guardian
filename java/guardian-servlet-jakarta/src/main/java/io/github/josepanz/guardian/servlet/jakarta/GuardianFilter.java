package io.github.josepanz.guardian.servlet.jakarta;

import io.github.josepanz.guardian.core.GuardianException;
import io.github.josepanz.guardian.core.mode.AllowedClients;
import io.github.josepanz.guardian.core.mode.GuardianEvent;
import io.github.josepanz.guardian.core.mode.GuardianEventLog;
import io.github.josepanz.guardian.core.mode.GuardianMode;
import io.github.josepanz.guardian.core.pipeline.CredentialPipeline;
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
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Set;
import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * Filtro de autenticación y autorización (adapter del {@link CredentialPipeline} al contenedor).
 * Fallo cerrado: toda ruta no declarada pública exige credencial; un rechazo es 401 genérico (sin
 * motivo en el cuerpo), 403 por scope o permiso faltante, 503 si el emisor o el store de nonces no
 * responden, 413 si el cuerpo GRS-1 excede el tope y 500 ante un error inesperado. Los motivos
 * ({@code code}) solo van al log, sin secretos. Con éxito fija el {@link Principal} como atributo y
 * como {@code getUserPrincipal()}; {@code isUserInRole} responde por scopes y permisos.
 *
 * <p>Modo ({@link GuardianMode}): {@code ENFORCE} (default) es lo descrito arriba; {@code SHADOW}
 * verifica y registra el resultado ({@link GuardianEventLog}) pero nunca rechaza (si la
 * verificación pasó expone el principal; si falló, la request sigue sin principal); {@code OFF} no
 * verifica ni expone principal. El modo se puede fijar por patrón de ruta ({@link
 * Builder#mode(String, GuardianMode)}) y la lista de clientes M2M permitidos también ({@link
 * Builder#allowClients(String, java.util.Collection)}).
 */
public final class GuardianFilter implements Filter {

  private static final Logger LOG = Logger.getLogger(GuardianFilter.class.getName());

  private final CredentialPipeline pipeline;
  private final List<Rule> rules;
  private final List<String> publicPaths;
  private final int maxBodyBytes;
  private final Clock clock;
  private final GuardianMode defaultMode;
  private final List<ModeRule> modeRules;
  private final List<ClientsRule> clientsRules;
  private final GuardianEventLog eventLog;

  private GuardianFilter(Builder b) {
    this.pipeline = b.pipeline;
    this.rules = Collections.unmodifiableList(new ArrayList<Rule>(b.rules));
    this.publicPaths = Collections.unmodifiableList(new ArrayList<String>(b.publicPaths));
    this.maxBodyBytes = b.maxBodyBytes;
    this.clock = b.clock;
    this.defaultMode = b.mode;
    this.modeRules = Collections.unmodifiableList(new ArrayList<ModeRule>(b.modeRules));
    this.clientsRules = Collections.unmodifiableList(new ArrayList<ClientsRule>(b.clientsRules));
    this.eventLog = b.eventLog;
  }

  /** Modo para un patrón de ruta. */
  private static final class ModeRule {
    private final String pattern;
    private final GuardianMode mode;

    ModeRule(String pattern, GuardianMode mode) {
      this.pattern = pattern;
      this.mode = mode;
    }
  }

  /** Clientes M2M permitidos para un patrón de ruta. */
  private static final class ClientsRule {
    private final String pattern;
    private final Set<String> clients;

    ClientsRule(String pattern, Set<String> clients) {
      this.pattern = pattern;
      this.clients = clients;
    }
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
    private GuardianMode mode = GuardianMode.ENFORCE;
    private final List<ModeRule> modeRules = new ArrayList<ModeRule>();
    private final List<ClientsRule> clientsRules = new ArrayList<ClientsRule>();
    private GuardianEventLog eventLog = GuardianEventLog.jul();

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
     * Modo por defecto del filtro (default {@code ENFORCE}, el comportamiento de siempre).
     *
     * @param mode {@code OFF}, {@code SHADOW} o {@code ENFORCE}
     * @return este builder
     */
    public Builder mode(GuardianMode mode) {
      if (mode == null) {
        throw new IllegalArgumentException("GUARDIAN_MODE_INVALID");
      }
      this.mode = mode;
      return this;
    }

    /**
     * Modo para las rutas que coinciden (gana la primera regla; sin coincidencia rige {@link
     * #mode(GuardianMode)}). Útil para pasar de a una ruta a {@code SHADOW} o {@code ENFORCE}.
     *
     * @param pattern patrón de ruta ({@code /x/**} o exacto)
     * @param mode modo de esas rutas
     * @return este builder
     */
    public Builder mode(String pattern, GuardianMode mode) {
      if (mode == null) {
        throw new IllegalArgumentException("GUARDIAN_MODE_INVALID");
      }
      modeRules.add(new ModeRule(pattern, mode));
      return this;
    }

    /**
     * Restringe las rutas que coinciden a los clientes M2M indicados ({@code clientId}; gana la
     * primera regla). Lista vacía = nadie (fallo cerrado). En {@code ENFORCE} responde 403
     * genérico; en {@code SHADOW} registra y deja pasar. Una entrada nula o vacía lanza.
     *
     * @param pattern patrón de ruta ({@code /x/**} o exacto)
     * @param clients ids de cliente permitidos
     * @return este builder
     */
    public Builder allowClients(String pattern, java.util.Collection<String> clients) {
      clientsRules.add(new ClientsRule(pattern, AllowedClients.parse(clients)));
      return this;
    }

    /**
     * Destino de los eventos de {@code SHADOW} (default: {@code java.util.logging}, una línea
     * JSON).
     *
     * @param log destino; no debe lanzar
     * @return este builder
     */
    public Builder eventLog(GuardianEventLog log) {
      if (log == null) {
        throw new IllegalArgumentException("eventLog es obligatorio");
      }
      this.eventLog = log;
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
    GuardianMode mode = modeFor(path);
    if (mode == GuardianMode.OFF) {
      chain.doFilter(request, response); // no verifica ni expone principal
      return;
    }
    boolean shadow = mode == GuardianMode.SHADOW;
    String route = request.getMethod() + " " + path;
    HttpServletRequest effective = request;
    boolean downstream = false; // en SHADOW los errores de la aplicación no son del filtro
    try {
      effective = ServletCredentials.withBodyIfSigned(request, maxBodyBytes);
      Principal principal;
      try {
        principal =
            pipeline.authenticate(
                ServletCredentials.from(effective, maxBodyBytes), clock.millis() / 1000L);
      } catch (GuardianException e) {
        if (!shadow) {
          throw e;
        }
        eventLog.log(
            GuardianEvent.deny(
                GuardianEvent.Check.ACCESS, e.getCode(), statusOf(e), route, null, null));
        downstream = true;
        chain.doFilter(effective, response); // sin principal
        return;
      }
      Denial denial = check(principal, path);
      if (denial != null) {
        if (!shadow) {
          deny(response, denial.status, denial.error, denial.challenge);
          return;
        }
        eventLog.log(
            GuardianEvent.deny(
                denial.check,
                denial.reason,
                denial.status,
                route,
                principal.credentialType(),
                principal.clientId()));
      } else if (shadow) {
        eventLog.log(
            GuardianEvent.allow(
                GuardianEvent.Check.ACCESS,
                route,
                principal.credentialType(),
                principal.clientId()));
      }
      effective.setAttribute(GuardianAttributes.PRINCIPAL, principal);
      effective.setAttribute(GuardianAttributes.SCOPES, principal.scopes());
      effective.setAttribute(GuardianAttributes.PERMISSIONS, principal.permissions());
      downstream = true;
      chain.doFilter(new PrincipalRequest(effective, principal), response);
    } catch (GuardianException e) {
      if (shadow && downstream) {
        throw e;
      }
      LOG.log(Level.FINE, "rechazo guardian: {0}", e.getCode());
      if (shadow) {
        shadowPass(chain, effective, response, route, e.getCode());
      } else if ("BODY_TOO_LARGE".equals(e.getCode())) {
        deny(response, 413, "payload_too_large", null);
      } else if (CredentialPipeline.isUnavailable(e)) {
        deny(response, 503, "service_unavailable", null);
      } else {
        deny(response, 401, "unauthorized", "Bearer");
      }
    } catch (RuntimeException e) {
      if (shadow && downstream) {
        throw e;
      }
      LOG.log(Level.SEVERE, "error inesperado en GuardianFilter: {0}", e.getClass().getName());
      if (shadow) {
        shadowPass(chain, effective, response, route, "INTERNAL_ERROR");
      } else {
        deny(response, 500, "server_error", null);
      }
    }
  }

  /** SHADOW: registra el rechazo simulado y deja pasar la request sin principal. */
  private void shadowPass(
      FilterChain chain,
      HttpServletRequest request,
      HttpServletResponse response,
      String route,
      String reason)
      throws IOException, ServletException {
    eventLog.log(GuardianEvent.deny(GuardianEvent.Check.ACCESS, reason, 0, route, null, null));
    chain.doFilter(request, response);
  }

  private static int statusOf(GuardianException e) {
    if ("BODY_TOO_LARGE".equals(e.getCode())) {
      return 413;
    }
    return CredentialPipeline.isUnavailable(e) ? 503 : 401;
  }

  /** Rechazo de autorización (scopes, permisos, step-up o clientes permitidos). */
  private static final class Denial {
    final GuardianEvent.Check check;
    final String reason;
    final int status;
    final String error;
    final String challenge;

    Denial(GuardianEvent.Check check, String reason, int status, String error, String challenge) {
      this.check = check;
      this.reason = reason;
      this.status = status;
      this.error = error;
      this.challenge = challenge;
    }
  }

  private Denial check(Principal principal, String path) {
    Rule rule = ruleFor(path);
    if (rule != null) {
      if (!Permissions.coversAll(principal.scopes(), rule.scopes)
          || !Permissions.coversAll(principal.permissions(), rule.permissions)) {
        return new Denial(GuardianEvent.Check.ACCESS, "FORBIDDEN", 403, "forbidden", null);
      }
      String challenge =
          StepUp.challengeIfInsufficient(
              principal, rule.minAcr, rule.maxAge, clock.millis() / 1000L);
      if (challenge != null) {
        return new Denial(
            GuardianEvent.Check.ACCESS,
            "STEP_UP_REQUIRED",
            401,
            "insufficient_user_authentication",
            challenge);
      }
    }
    for (ClientsRule c : clientsRules) {
      if (matches(c.pattern, path)) {
        if (!AllowedClients.isAllowed(principal, c.clients)) {
          return new Denial(
              GuardianEvent.Check.ALLOWED_CLIENTS, "CLIENT_NOT_ALLOWED", 403, "forbidden", null);
        }
        break;
      }
    }
    return null;
  }

  private GuardianMode modeFor(String path) {
    for (ModeRule m : modeRules) {
      if (matches(m.pattern, path)) {
        return m.mode;
      }
    }
    return defaultMode;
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
