package io.github.josepanz.guardian.spring.boot3.app;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import io.github.josepanz.guardian.core.captcha.CaptchaSiteverifyClient;
import io.github.josepanz.guardian.core.http.UrlConnectionTransport;
import io.github.josepanz.guardian.core.mode.GuardianEvent;
import io.github.josepanz.guardian.core.mode.GuardianEventLog;
import io.github.josepanz.guardian.core.mode.GuardianMode;
import io.github.josepanz.guardian.core.pipeline.Principal;
import io.github.josepanz.guardian.core.token.AccessTokenSigner;
import io.github.josepanz.guardian.spring.boot3.AllowedClientsInterceptor;
import io.github.josepanz.guardian.spring.boot3.CaptchaInterceptor;
import io.github.josepanz.guardian.spring.boot3.GuardianAllowedClients;
import io.github.josepanz.guardian.spring.boot3.GuardianAuthenticationToken;
import io.github.josepanz.guardian.spring.boot3.GuardianAuthz;
import io.github.josepanz.guardian.spring.boot3.GuardianProperties;
import io.github.josepanz.guardian.spring.boot3.RequireCaptcha;
import io.github.josepanz.guardian.spring.boot3.testing.StubServer;
import java.net.URI;
import java.util.Arrays;
import java.util.Collections;
import java.util.Date;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.web.method.HandlerMethod;

/** Modo off/shadow/enforce, captcha con modo y {@code @GuardianAllowedClients} en el starter. */
@SpringBootTest(
    classes = TestApp.class,
    properties = {"guardian.mode=shadow", "guardian.security.public-paths=/open"})
@AutoConfigureMockMvc
@Import(GuardianModeStarterTest.Capture.class)
class GuardianModeStarterTest {

  private static final String ISS = "https://auth.example.com";
  private static final String AUD = "api://orders";
  private static final List<GuardianEvent> EVENTS = new CopyOnWriteArrayList<GuardianEvent>();
  private static StubServer stub;
  private static ECKey key;

  @TestConfiguration
  static class Capture {
    @Bean
    GuardianEventLog guardianEventLog() {
      return EVENTS::add;
    }
  }

  @Autowired private MockMvc mvc;

  @AfterAll
  static void stopStub() {
    stub.close();
  }

  @BeforeEach
  @AfterEach
  void clear() {
    EVENTS.clear();
    SecurityContextHolder.clearContext();
  }

  @DynamicPropertySource
  static void props(DynamicPropertyRegistry r) throws Exception {
    key = new ECKeyGenerator(Curve.P_256).keyID("k1").algorithm(JWSAlgorithm.ES256).generate();
    stub =
        new StubServer()
            .on("/jwks", q -> new StubServer.Reply(200, new JWKSet(key.toPublicJWK()).toString()))
            .on("/siteverify", q -> new StubServer.Reply(200, "{\"success\":false}"))
            .start();
    r.add("guardian.issuer", () -> ISS);
    r.add("guardian.audience", () -> AUD);
    r.add("guardian.jwks.uri", () -> stub.url("/jwks"));
    r.add("guardian.captcha.siteverify-url", () -> stub.url("/siteverify"));
    r.add("guardian.captcha.secret", () -> "secreta-falsa");
  }

  private String bearer(String scope) throws Exception {
    long now = System.currentTimeMillis() / 1000L;
    return "Bearer "
        + new AccessTokenSigner(key)
            .sign(
                new JWTClaimsSet.Builder()
                    .issuer(ISS)
                    .audience(AUD)
                    .subject("user-1")
                    .jwtID("j")
                    .issueTime(new Date(now * 1000))
                    .notBeforeTime(new Date(now * 1000))
                    .expirationTime(new Date((now + 300) * 1000))
                    .claim("tid", "t1")
                    .claim("client_id", "c1")
                    .claim("scope", scope)
                    .claim("acr", "urn:guardian:acr:1")
                    .build());
  }

  @Test
  void shadowSinCredencialNoBloqueaYRegistraElMotivo() throws Exception {
    mvc.perform(get("/orders")).andExpect(status().isOk()).andExpect(content().string("orders"));
    assertThat(EVENTS).extracting(GuardianEvent::reason).contains("NO_CREDENTIALS");
    assertThat(EVENTS.get(0).route()).isEqualTo("GET /orders");
  }

  @Test
  void shadowConTokenInvalidoPasaSinPrincipal() throws Exception {
    mvc.perform(
            get("/open")
                .header("Authorization", "Bearer " + "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"))
        .andExpect(status().isOk());
    assertThat(EVENTS).isNotEmpty();
    assertThat(EVENTS.get(0).denied()).isTrue();
    assertThat(EVENTS.get(0).toJson()).doesNotContain("xxxxxxxx");
  }

  @Test
  void shadowConTokenValidoExponeElPrincipalYRegistraAllow() throws Exception {
    mvc.perform(get("/items").header("Authorization", bearer("items:read")))
        .andExpect(status().isOk())
        .andExpect(content().string("items:user-1"));
    assertThat(EVENTS.get(0).denied()).isFalse();
    assertThat(EVENTS.get(0).clientId()).isEqualTo("c1");
  }

  @Test
  void guardianAuthzNoBloqueaEnShadowPeroLasExpresionesNativasSiAplican() throws Exception {
    // sin el scope: guardianAuthz solo registra; hasAuthority (nativo) sigue rechazando
    mvc.perform(get("/orders").header("Authorization", bearer("items:read")))
        .andExpect(status().isOk());
    mvc.perform(get("/items").header("Authorization", bearer("orders:read")))
        .andExpect(status().isForbidden());
    assertThat(EVENTS).extracting(GuardianEvent::reason).contains("SCOPE_MISSING");
  }

  @Test
  void stepUpEnShadowRegistraYDejaPasar() throws Exception {
    mvc.perform(get("/admin").header("Authorization", bearer("a:b")))
        .andExpect(status().isForbidden()); // PERM_users:read nativo: no hay permiso
    assertThat(EVENTS).extracting(GuardianEvent::reason).contains("STEP_UP_REQUIRED");
  }

  @Test
  void allowedClientsEnShadowRegistraYDejaPasar() throws Exception {
    mvc.perform(get("/svc").header("Authorization", bearer("a:b")))
        .andExpect(status().isOk())
        .andExpect(content().string("svc"));
    assertThat(EVENTS)
        .anyMatch(e -> e.check() == GuardianEvent.Check.ALLOWED_CLIENTS && e.denied());
  }

  @Test
  void captchaHeredaElModoGlobal() throws Exception {
    mvc.perform(
            post("/login").header("Authorization", bearer("a:b")).header("x-captcha-token", "malo"))
        .andExpect(status().isOk());
    assertThat(EVENTS)
        .anyMatch(
            e ->
                e.check() == GuardianEvent.Check.CAPTCHA
                    && e.denied()
                    && "CAPTCHA_INVALID".equals(e.reason()));
  }

  // ---- unitarios de los componentes --------------------------------------------------

  static class Handlers {
    @GuardianAllowedClients("svc-a")
    public void onlyA() {}

    @GuardianAllowedClients({})
    public void nobody() {}

    @GuardianAllowedClients({"svc-a", ""})
    public void broken() {}

    public void plain() {}

    @RequireCaptcha
    public void captcha() {}
  }

  @GuardianAllowedClients({"svc-a", "svc-b"})
  static class ClassLevel {
    public void inherits() {}

    @GuardianAllowedClients("svc-b")
    public void overrides() {}
  }

  private static void login(String sub, String clientId) {
    Principal p =
        new Principal(
            "api_key",
            sub,
            null,
            clientId,
            Collections.<String>emptySet(),
            Collections.<String>emptySet(),
            null,
            null);
    SecurityContextHolder.getContext()
        .setAuthentication(
            new GuardianAuthenticationToken(p, Arrays.asList(new SimpleGrantedAuthority("X"))));
  }

  private static boolean allowed(
      AllowedClientsInterceptor i, Object bean, String method, MockHttpServletResponse res)
      throws Exception {
    return i.preHandle(
        new MockHttpServletRequest("GET", "/r"),
        res,
        new HandlerMethod(bean, bean.getClass().getMethod(method)));
  }

  @Test
  void allowedClientsEnforceFallaCerrado() throws Exception {
    AllowedClientsInterceptor i = new AllowedClientsInterceptor(GuardianMode.ENFORCE, EVENTS::add);
    MockHttpServletResponse res = new MockHttpServletResponse();
    login("svc-a", "svc-a");
    assertThat(allowed(i, new Handlers(), "onlyA", res)).isTrue();
    assertThat(allowed(i, new Handlers(), "plain", res)).isTrue();
    assertThat(allowed(i, new Handlers(), "nobody", res)).isFalse(); // vacio = nadie
    assertThat(res.getStatus()).isEqualTo(403);
    assertThat(res.getContentAsString()).isEqualTo("{\"error\":\"forbidden\"}");
    assertThat(allowed(i, new Handlers(), "broken", new MockHttpServletResponse())).isFalse();
    login("svc-z", "svc-z");
    assertThat(allowed(i, new Handlers(), "onlyA", new MockHttpServletResponse())).isFalse();
    login("user-1", "svc-a"); // un usuario (sub != client_id) no es M2M
    assertThat(allowed(i, new Handlers(), "onlyA", new MockHttpServletResponse())).isFalse();
    SecurityContextHolder.clearContext(); // sin principal: nadie
    assertThat(allowed(i, new Handlers(), "onlyA", new MockHttpServletResponse())).isFalse();
    assertThat(EVENTS).isEmpty();
  }

  @Test
  void allowedClientsMetodoReemplazaAClase() throws Exception {
    AllowedClientsInterceptor i = new AllowedClientsInterceptor(GuardianMode.ENFORCE, EVENTS::add);
    login("svc-a", "svc-a");
    assertThat(allowed(i, new ClassLevel(), "inherits", new MockHttpServletResponse())).isTrue();
    assertThat(allowed(i, new ClassLevel(), "overrides", new MockHttpServletResponse())).isFalse();
    login("svc-b", "svc-b");
    assertThat(allowed(i, new ClassLevel(), "overrides", new MockHttpServletResponse())).isTrue();
  }

  @Test
  void allowedClientsShadowYOff() throws Exception {
    login("svc-z", "svc-z");
    AllowedClientsInterceptor shadow =
        new AllowedClientsInterceptor(GuardianMode.SHADOW, EVENTS::add);
    assertThat(allowed(shadow, new Handlers(), "onlyA", new MockHttpServletResponse())).isTrue();
    assertThat(EVENTS).hasSize(1);
    assertThat(EVENTS.get(0).reason()).isEqualTo("CLIENT_NOT_ALLOWED");
    assertThat(EVENTS.get(0).clientId()).isEqualTo("svc-z");
    login("svc-a", "svc-a");
    assertThat(allowed(shadow, new Handlers(), "onlyA", new MockHttpServletResponse())).isTrue();
    assertThat(EVENTS.get(1).denied()).isFalse();
    AllowedClientsInterceptor off = new AllowedClientsInterceptor(GuardianMode.OFF, EVENTS::add);
    assertThat(allowed(off, new Handlers(), "nobody", new MockHttpServletResponse())).isTrue();
    assertThat(EVENTS).hasSize(2);
  }

  @Test
  void captchaInterceptorOffShadowYEnforce() throws Exception {
    Handlers h = new Handlers();
    HandlerMethod hm = new HandlerMethod(h, Handlers.class.getMethod("captcha"));
    CaptchaSiteverifyClient client =
        new CaptchaSiteverifyClient(
            new UrlConnectionTransport(), URI.create(stub.url("/siteverify")), new byte[] {1});
    MockHttpServletResponse res = new MockHttpServletResponse();
    assertThat(
            new CaptchaInterceptor(client, "x-t", GuardianMode.ENFORCE, EVENTS::add)
                .preHandle(new MockHttpServletRequest(), res, hm))
        .isFalse();
    assertThat(res.getStatus()).isEqualTo(403);
    assertThat(
            new CaptchaInterceptor(client, "x-t", GuardianMode.SHADOW, EVENTS::add)
                .preHandle(new MockHttpServletRequest(), new MockHttpServletResponse(), hm))
        .isTrue();
    assertThat(EVENTS.get(0).reason()).isEqualTo("CAPTCHA_REQUIRED");
    // sin captcha configurado: en shadow pasa y registra; en off pasa sin registrar
    assertThat(
            new CaptchaInterceptor(null, "x-t", GuardianMode.SHADOW, EVENTS::add)
                .preHandle(new MockHttpServletRequest(), new MockHttpServletResponse(), hm))
        .isTrue();
    assertThat(EVENTS.get(1).reason()).isEqualTo("CAPTCHA_NOT_CONFIGURED");
    assertThat(
            new CaptchaInterceptor(null, "x-t", GuardianMode.OFF, EVENTS::add)
                .preHandle(new MockHttpServletRequest(), new MockHttpServletResponse(), hm))
        .isTrue();
    assertThat(EVENTS).hasSize(2);
  }

  @Test
  void authzOffYShadow() {
    login("svc-a", "svc-a"); // sin authorities SCOPE_/PERM_
    assertThat(new GuardianAuthz().hasScope("a:b")).isFalse();
    assertThat(new GuardianAuthz(GuardianMode.OFF, EVENTS::add).hasPermission("a:b")).isTrue();
    assertThat(EVENTS).isEmpty();
    assertThat(new GuardianAuthz(GuardianMode.SHADOW, EVENTS::add).hasPermission("a:b")).isTrue();
    assertThat(EVENTS.get(0).reason()).isEqualTo("PERMISSION_DENIED");
  }

  @Test
  void elModoInvalidoImpideArrancar() {
    GuardianProperties p = new GuardianProperties();
    assertThat(p.resolveMode()).isEqualTo(GuardianMode.ENFORCE);
    p.setMode("SHADOW");
    assertThat(p.resolveMode()).isEqualTo(GuardianMode.SHADOW);
    p.setMode("monitor");
    assertThatThrownBy(p::resolveMode)
        .isInstanceOf(IllegalStateException.class)
        .hasMessageContaining("guardian.mode");
  }
}
