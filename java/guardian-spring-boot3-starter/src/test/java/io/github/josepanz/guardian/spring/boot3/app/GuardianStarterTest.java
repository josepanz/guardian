package io.github.josepanz.guardian.spring.boot3.app;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import io.github.josepanz.guardian.core.token.AccessTokenSigner;
import io.github.josepanz.guardian.spring.boot3.GuardianAutoConfiguration;
import io.github.josepanz.guardian.spring.boot3.testing.StubServer;
import java.util.Arrays;
import java.util.Date;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;

@SpringBootTest(classes = TestApp.class)
@AutoConfigureMockMvc
class GuardianStarterTest {

  private static final String ISS = "https://auth.example.com";
  private static final String AUD = "api://orders";
  private static StubServer stub;
  private static ECKey key;
  private static volatile int jwksStatus = 200;

  @Autowired private MockMvc mvc;

  @AfterAll
  static void stopStub() {
    stub.close();
  }

  @DynamicPropertySource
  static void props(DynamicPropertyRegistry r) throws Exception {
    key = new ECKeyGenerator(Curve.P_256).keyID("k1").algorithm(JWSAlgorithm.ES256).generate();
    stub =
        new StubServer()
            .on(
                "/jwks",
                q -> new StubServer.Reply(jwksStatus, new JWKSet(key.toPublicJWK()).toString()))
            .on(
                "/siteverify",
                q ->
                    new StubServer.Reply(
                        200,
                        q.body.contains("response=good")
                            ? "{\"success\":true,\"action\":\"login\"}"
                            : "{\"success\":false}"))
            .start();
    r.add("guardian.issuer", () -> ISS);
    r.add("guardian.audience", () -> AUD);
    r.add("guardian.jwks.uri", () -> stub.url("/jwks"));
    r.add("guardian.security.public-paths", () -> "/open");
    r.add("guardian.captcha.siteverify-url", () -> stub.url("/siteverify"));
    r.add("guardian.captcha.secret", () -> "secreta-falsa");
  }

  private String jwt(String scope, String acr) throws Exception {
    long now = System.currentTimeMillis() / 1000L;
    return new AccessTokenSigner(key)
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
                .claim("permissions", Arrays.asList("users:read"))
                .claim("acr", acr)
                .build());
  }

  private String bearer(String scope, String acr) throws Exception {
    return "Bearer " + jwt(scope, acr);
  }

  @Test
  void sinCredencialesResponde401ConDesafioYLasRutasPublicasPasan() throws Exception {
    mvc.perform(get("/items"))
        .andExpect(status().isUnauthorized())
        .andExpect(header().string("WWW-Authenticate", "Bearer"));
    mvc.perform(get("/open")).andExpect(status().isOk()).andExpect(content().string("open"));
  }

  @Test
  void preAuthorizeConAuthorityScopeFuncionaYSinScopeEs403() throws Exception {
    mvc.perform(get("/items").header("Authorization", bearer("items:read", "urn:guardian:acr:1")))
        .andExpect(status().isOk())
        .andExpect(content().string("items:user-1"));
    mvc.perform(get("/items").header("Authorization", bearer("orders:read", "urn:guardian:acr:1")))
        .andExpect(status().isForbidden());
  }

  @Test
  void elComodinDeScopeSeResuelveConGuardianAuthz() throws Exception {
    mvc.perform(get("/orders").header("Authorization", bearer("orders:*", "urn:guardian:acr:1")))
        .andExpect(status().isOk());
    mvc.perform(get("/orders").header("Authorization", bearer("items:*", "urn:guardian:acr:1")))
        .andExpect(status().isForbidden());
  }

  @Test
  void losPermisosSeConviertenEnAuthoritiesPerm() throws Exception {
    mvc.perform(get("/users").header("Authorization", bearer("a:b", "urn:guardian:acr:1")))
        .andExpect(status().isOk());
  }

  @Test
  void allowedClientsEnEnforceRechazaAUnUsuarioYSinCredencial() throws Exception {
    mvc.perform(get("/svc")).andExpect(status().isUnauthorized());
    mvc.perform(get("/svc").header("Authorization", bearer("a:b", "urn:guardian:acr:1")))
        .andExpect(status().isForbidden())
        .andExpect(content().string("{\"error\":\"forbidden\"}"));
  }

  @Test
  void elStepUpResponde401Rfc9470() throws Exception {
    mvc.perform(get("/admin").header("Authorization", bearer("a:b", "urn:guardian:acr:1")))
        .andExpect(status().isUnauthorized())
        .andExpect(
            header()
                .string(
                    "WWW-Authenticate",
                    org.hamcrest.Matchers.containsString(
                        "error=\"insufficient_user_authentication\"")))
        .andExpect(
            header()
                .string(
                    "WWW-Authenticate",
                    org.hamcrest.Matchers.containsString("acr_values=\"urn:guardian:acr:2\"")));
    mvc.perform(get("/admin").header("Authorization", bearer("a:b", "urn:guardian:acr:2")))
        .andExpect(status().isOk());
  }

  @Test
  void unTokenAlteradoEs401YNoSeEcoaEnLaRespuesta() throws Exception {
    String t = jwt("items:read", "urn:guardian:acr:1");
    mvc.perform(
            get("/items")
                .header("Authorization", "Bearer " + t.substring(0, t.length() - 3) + "AAA"))
        .andExpect(status().isUnauthorized())
        .andExpect(content().string("{\"error\":\"unauthorized\"}"));
  }

  @Test
  void elGuardDeCaptchaExigeUnTokenValidoDeSiteverify() throws Exception {
    String auth = bearer("a:b", "urn:guardian:acr:1");
    mvc.perform(post("/login").header("Authorization", auth))
        .andExpect(status().isForbidden())
        .andExpect(content().string("{\"error\":\"captcha_required\"}"));
    mvc.perform(post("/login").header("Authorization", auth).header("x-captcha-token", "bad"))
        .andExpect(status().isForbidden())
        .andExpect(content().string("{\"error\":\"captcha_invalid\"}"));
    mvc.perform(post("/login").header("Authorization", auth).header("x-captcha-token", "good"))
        .andExpect(status().isOk());
  }

  @Test
  void sinConfiguracionElContextoNoArrancaFalloCerrado() {
    new ApplicationContextRunner()
        .withConfiguration(AutoConfigurations.of(GuardianAutoConfiguration.class))
        .run(ctx -> org.assertj.core.api.Assertions.assertThat(ctx).hasFailed());
  }

  @Test
  void unKidDesconocidoConElEmisorCaidoNoConcedeAcceso() throws Exception {
    jwksStatus = 500;
    try {
      // kid nuevo para forzar la descarga: el token usa una clave ajena
      ECKey other =
          new ECKeyGenerator(Curve.P_256).keyID("otro").algorithm(JWSAlgorithm.ES256).generate();
      long now = System.currentTimeMillis() / 1000L;
      String t =
          new AccessTokenSigner(other)
              .sign(
                  new JWTClaimsSet.Builder()
                      .issuer(ISS)
                      .audience(AUD)
                      .subject("u")
                      .jwtID("j")
                      .issueTime(new Date(now * 1000))
                      .notBeforeTime(new Date(now * 1000))
                      .expirationTime(new Date((now + 300) * 1000))
                      .claim("tid", "t")
                      .claim("client_id", "c")
                      .build());
      // Un kid desconocido con el emisor caído no concede acceso (401 por UNKNOWN_KID o 503 si no
      // hay caché).
      mvc.perform(get("/items").header("Authorization", "Bearer " + t))
          .andExpect(status().isUnauthorized());
    } finally {
      jwksStatus = 200;
    }
  }
}
