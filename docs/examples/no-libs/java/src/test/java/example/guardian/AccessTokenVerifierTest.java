package example.guardian;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import com.nimbusds.jose.jwk.source.ImmutableJWKSet;
import com.nimbusds.jose.proc.SecurityContext;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import java.util.Date;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/** Pruebas del verificador con una clave EC generada en la prueba (sin red ni claves reales). */
class AccessTokenVerifierTest {
  private static final String KID = "k1";
  private ECKey key;
  private AccessTokenVerifier verifier;

  @BeforeEach
  void setUp() throws Exception {
    key = new ECKeyGenerator(Curve.P_256).keyID(KID).generate();
    verifier = new AccessTokenVerifier(
        new ImmutableJWKSet<SecurityContext>(new JWKSet(key.toPublicJWK())),
        AccessTokenVerifier.ISSUER,
        AccessTokenVerifier.AUDIENCE);
  }

  private JWTClaimsSet.Builder claims() {
    long now = System.currentTimeMillis();
    return new JWTClaimsSet.Builder()
        .issuer(AccessTokenVerifier.ISSUER)
        .audience(AccessTokenVerifier.AUDIENCE)
        .subject("user-1")
        .issueTime(new Date(now))
        .expirationTime(new Date(now + 300_000));
  }

  private String sign(ECKey signingKey, JWTClaimsSet claims, String typ) throws Exception {
    SignedJWT jwt = new SignedJWT(
        new JWSHeader.Builder(JWSAlgorithm.ES256).keyID(KID).type(new JOSEObjectType(typ)).build(), claims);
    jwt.sign(new ECDSASigner(signingKey));
    return jwt.serialize();
  }

  private String sign(JWTClaimsSet claims) throws Exception {
    return sign(key, claims, "at+jwt");
  }

  private static void assertStatus(int status, Runnable call) {
    AccessTokenVerifier.AuthException e = assertThrows(AccessTokenVerifier.AuthException.class, call::run);
    assertEquals(status, e.status);
  }

  @Test
  void aceptaUnTokenValido() throws Exception {
    assertEquals("user-1", verifier.verify(sign(claims().build())).getSubject());
  }

  @Test
  void rechazaTypDistintoDeAtJwt() throws Exception {
    String token = sign(key, claims().build(), "JWT");
    assertStatus(401, () -> verifier.verify(token));
  }

  @Test
  void rechazaIssAudYSubIncorrectosOAusentes() throws Exception {
    String badIss = sign(claims().issuer("https://evil.example.com").build());
    String badAud = sign(claims().audience("https://otra-api.example.com").build());
    String noSub = sign(new JWTClaimsSet.Builder()
        .issuer(AccessTokenVerifier.ISSUER)
        .audience(AccessTokenVerifier.AUDIENCE)
        .issueTime(new Date())
        .expirationTime(new Date(System.currentTimeMillis() + 300_000))
        .build());
    assertStatus(401, () -> verifier.verify(badIss));
    assertStatus(401, () -> verifier.verify(badAud));
    assertStatus(401, () -> verifier.verify(noSub));
  }

  @Test
  void toleraHasta30SegundosDeExpYRechazaMas() throws Exception {
    long now = System.currentTimeMillis();
    String within = sign(claims().expirationTime(new Date(now - 10_000)).build());
    String beyond = sign(claims().expirationTime(new Date(now - 120_000)).build());
    assertDoesNotThrow(() -> verifier.verify(within));
    assertStatus(401, () -> verifier.verify(beyond));
  }

  @Test
  void rechazaUnTokenAtadoCnfYUnaFirmaAjena() throws Exception {
    String bound = sign(claims().claim("cnf", Map.of("jkt", "abc")).build());
    String foreign = sign(new ECKeyGenerator(Curve.P_256).keyID(KID).generate(), claims().build(), "at+jwt");
    assertStatus(401, () -> verifier.verify(bound));
    assertStatus(401, () -> verifier.verify(foreign));
  }

  @Test
  void rechazaTokensMalFormados() {
    assertStatus(401, () -> verifier.verify("abc"));
    assertStatus(401, () -> verifier.verify("a.b.c"));
  }

  @Test
  void permisosConComodinDeRecurso() throws Exception {
    JWTClaimsSet withWildcard = claims().claim("permissions", List.of("orders:*")).build();
    assertDoesNotThrow(() -> AccessTokenVerifier.requirePermission(withWildcard, "orders:read"));
    assertStatus(403, () -> AccessTokenVerifier.requirePermission(withWildcard, "ordersx:read"));
    assertStatus(403, () -> AccessTokenVerifier.requirePermission(claims().build(), "orders:read"));
    JWTClaimsSet exact = claims().claim("permissions", List.of("orders:read")).build();
    assertStatus(403, () -> AccessTokenVerifier.requirePermission(exact, "orders:refund"));
  }

  @Test
  void stepUpConDesafioRfc9470() {
    long nowSeconds = System.currentTimeMillis() / 1000;
    JWTClaimsSet fresh = claims().claim("acr", "urn:guardian:acr:2").claim("auth_time", nowSeconds).build();
    assertDoesNotThrow(() -> AccessTokenVerifier.requireAcr(fresh, "urn:guardian:acr:2", 300L));

    JWTClaimsSet low = claims().claim("acr", "urn:guardian:acr:1").build();
    AccessTokenVerifier.AuthException e = assertThrows(
        AccessTokenVerifier.AuthException.class,
        () -> AccessTokenVerifier.requireAcr(low, "urn:guardian:acr:2", 300L));
    assertEquals(401, e.status);
    assertEquals(
        "Bearer error=\"insufficient_user_authentication\", acr_values=\"urn:guardian:acr:2\", max_age=\"300\"",
        e.wwwAuthenticate);

    JWTClaimsSet stale = claims().claim("acr", "urn:guardian:acr:3").claim("auth_time", nowSeconds - 900).build();
    assertStatus(401, () -> AccessTokenVerifier.requireAcr(stale, "urn:guardian:acr:2", 300L));
    AccessTokenVerifier.AuthException noMax = assertThrows(
        AccessTokenVerifier.AuthException.class,
        () -> AccessTokenVerifier.requireAcr(low, "urn:guardian:acr:2", null));
    assertEquals(
        "Bearer error=\"insufficient_user_authentication\", acr_values=\"urn:guardian:acr:2\"", noMax.wwwAuthenticate);
  }
}
