package io.github.josepanz.guardian.core.token;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.github.josepanz.guardian.core.GuardianException;
import io.github.josepanz.guardian.core.http.UrlConnectionTransport;
import io.github.josepanz.guardian.core.jwks.RemoteJwkSource;
import io.github.josepanz.guardian.core.pipeline.BearerCredentialVerifier;
import io.github.josepanz.guardian.core.pipeline.Credential;
import io.github.josepanz.guardian.core.pipeline.CredentialType;
import io.github.josepanz.guardian.core.pipeline.VerifiedCredential;
import io.github.josepanz.guardian.core.pq.HybridJws;
import io.github.josepanz.guardian.core.pq.PqProfile;
import io.github.josepanz.guardian.core.testing.MutableClock;
import io.github.josepanz.guardian.core.testing.StubServer;
import io.github.josepanz.guardian.core.vectors.Vectors;
import java.io.IOException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

/**
 * Tokens emitidos por el auth-server (access token de un cliente classic, hybrid y pq), verificados
 * por el core Java: el fixture {@code spec/vectors/pq/cross/auth-server.json} lo escribe el e2e
 * {@code token-profiles} del servidor (con {@code GUARDIAN_WRITE_CROSS=1}) y lo verifica también el
 * core Node. Cubre el fallo cerrado: {@code pq} exige el verificador PQ y {@code hybrid} exige las
 * dos firmas.
 */
class AuthServerTokensTest {

  private static final ObjectMapper MAPPER = new ObjectMapper();

  private final JsonNode fixture = load();
  private final String issuer = fixture.get("issuer").asText();
  private final String audience = fixture.get("audience").asText();
  private final long now = fixture.get("now").asLong();

  private static JsonNode load() {
    try {
      return MAPPER.readTree(
          Files.readAllBytes(
              Vectors.dir().resolve("pq").resolve("cross").resolve("auth-server.json")));
    } catch (IOException e) {
      throw new IllegalStateException(e);
    }
  }

  @SuppressWarnings("unchecked")
  private List<Map<String, Object>> keys() {
    List<Map<String, Object>> out = new ArrayList<Map<String, Object>>();
    for (JsonNode k : fixture.get("jwks").get("keys")) {
      out.add(MAPPER.convertValue(k, Map.class));
    }
    return out;
  }

  private String accessToken(String profile) {
    for (JsonNode t : fixture.get("tokens")) {
      if (profile.equals(t.get("profile").asText())) {
        return t.get("access_token").asText();
      }
    }
    throw new IllegalStateException("falta el token " + profile);
  }

  private ProfileAccessTokenVerifier verifier(PqProfile profile) {
    return new ProfileAccessTokenVerifier(profile, keys(), issuer, audience, 0);
  }

  private static void assertCode(Runnable r, String code) {
    assertThatThrownBy(r::run)
        .isInstanceOf(GuardianException.class)
        .extracting(e -> ((GuardianException) e).getCode())
        .isEqualTo(code);
  }

  @Test
  void cadaTokenSeVerificaConElPerfilDeSuCliente() {
    for (JsonNode t : fixture.get("tokens")) {
      String profile = t.get("profile").asText();
      AccessTokenClaims claims =
          verifier(PqProfile.parse(profile)).verify(t.get("access_token").asText(), now);
      assertThat(claims.all().get("client_id")).isEqualTo(t.get("client_id").asText());
      // el ID token: firma bajo el perfil (no lleva nbf ni jti, los valida el cliente OIDC)
      HybridJws.Verified id = HybridJws.verify(t.get("id_token").asText(), profile, resolver());
      assertThat(id.algorithms()).hasSameSizeAs(PqProfile.parse(profile).signatureAlgs());
    }
  }

  private HybridJws.KeyResolver resolver() {
    final List<Map<String, Object>> keys = keys();
    return new HybridJws.KeyResolver() {
      @Override
      public HybridJws.VerifyKey resolve(String kid) {
        for (Map<String, Object> k : keys) {
          if (kid.equals(k.get("kid"))) {
            return "AKP".equals(k.get("kty"))
                ? HybridJws.VerifyKey.mlDsa65(
                    io.github.josepanz.guardian.core.codec.B64u.decode((String) k.get("pub")))
                : HybridJws.VerifyKey.es256(
                    io.github.josepanz.guardian.core.codec.B64u.decode((String) k.get("x")),
                    io.github.josepanz.guardian.core.codec.B64u.decode((String) k.get("y")));
          }
        }
        return null;
      }
    };
  }

  @Test
  void unVerificadorClasicoAceptaElHibridoIgnorandoPqs() {
    assertThat(verifier(PqProfile.CLASSIC).verify(accessToken("hybrid"), now).subject())
        .isEqualTo(verifier(PqProfile.HYBRID).verify(accessToken("hybrid"), now).subject());
  }

  @Test
  void falloCerradoSiFaltaUnaFirmaDelPerfil() {
    final String classic = accessToken("classic");
    final String pq = accessToken("pq");
    assertCode(() -> verifier(PqProfile.HYBRID).verify(classic, now), "PQ_SIGNATURE_MISSING");
    assertCode(() -> verifier(PqProfile.PQ).verify(classic, now), "PQ_SIGNATURE_MISSING");
    assertCode(() -> verifier(PqProfile.CLASSIC).verify(pq, now), "CLASSIC_SIGNATURE_MISSING");
    assertCode(() -> verifier(PqProfile.HYBRID).verify(pq, now), "CLASSIC_SIGNATURE_MISSING");
  }

  @Test
  void rechazaVencidoAudienciaAjenaYFirmaAlterada() {
    final String hybrid = accessToken("hybrid");
    assertCode(() -> verifier(PqProfile.HYBRID).verify(hybrid, now + 100_000), "EXPIRED");
    assertCode(
        () ->
            new ProfileAccessTokenVerifier(PqProfile.HYBRID, keys(), issuer, "https://otra", 0)
                .verify(hybrid, now),
        "BAD_AUDIENCE");
    final String pq = accessToken("pq");
    int mid = pq.length() / 2;
    final String bad =
        pq.substring(0, mid) + (pq.charAt(mid) == 'A' ? 'B' : 'A') + pq.substring(mid + 1);
    assertThatThrownBy(() -> verifier(PqProfile.PQ).verify(bad, now))
        .isInstanceOf(GuardianException.class);
  }

  @Test
  void laJwksConClavesAkpNoTiraAbajoAlResto() throws Exception {
    final String doc = fixture.get("jwks").toString();
    StubServer server = new StubServer().on("/jwks", r -> new StubServer.Reply(200, doc)).start();
    try {
      RemoteJwkSource source =
          new RemoteJwkSource(
              new UrlConnectionTransport(),
              URI.create(server.url("/jwks")),
              Duration.ofSeconds(300),
              Duration.ofSeconds(30),
              new MutableClock(1_000_000L));
      // nimbus solo conoce las clásicas; las AKP llegan como JSON para los perfiles PQ
      assertThat(source.keysFor(null).getKeys()).hasSize(1);
      assertThat(source.rawKeysFor((String) null)).hasSize(2);

      for (String profile : new String[] {"classic", "hybrid", "pq"}) {
        BearerCredentialVerifier bearer =
            new BearerCredentialVerifier(
                source, issuer, audience, 0, null, null, PqProfile.parse(profile));
        String token = accessToken(profile);
        assertThat(token.length()).isGreaterThan(20);
        VerifiedCredential v =
            bearer.verify(
                new Credential(
                    CredentialType.BEARER, token.getBytes(StandardCharsets.US_ASCII), null),
                now);
        assertThat(v.attributes().get("iss")).isEqualTo(issuer);
      }
      // un verificador classic de la librería no acepta un token pq (fallo cerrado)
      final BearerCredentialVerifier classicOnly =
          new BearerCredentialVerifier(source, issuer, audience, 0, null, null, PqProfile.CLASSIC);
      final String pq = accessToken("pq");
      assertThatThrownBy(
              () ->
                  classicOnly.verify(
                      new Credential(
                          CredentialType.BEARER, pq.getBytes(StandardCharsets.US_ASCII), null),
                      now))
          .isInstanceOf(GuardianException.class);
    } finally {
      server.close();
    }
  }
}
