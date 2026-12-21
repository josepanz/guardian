package example.guardian;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.jwk.source.JWKSourceBuilder;
import com.nimbusds.jose.proc.BadJOSEException;
import com.nimbusds.jose.proc.DefaultJOSEObjectTypeVerifier;
import com.nimbusds.jose.proc.JWSVerificationKeySelector;
import com.nimbusds.jose.proc.SecurityContext;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.proc.DefaultJWTClaimsVerifier;
import com.nimbusds.jwt.proc.DefaultJWTProcessor;
import java.io.IOException;
import java.net.URI;
import java.text.ParseException;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * Verifica access tokens de guardian con Nimbus (sin Spring ni librerías de guardian).
 * alg en lista cerrada, typ at+jwt, iss exacto, aud = recurso, exp/nbf con tolerancia de 30 s,
 * JWKS en caché con refresco limitado ante un kid desconocido, y se prohíbe `cnf` (token atado).
 */
public final class AccessTokenVerifier {
  public static final String ISSUER = "https://auth.example.com";
  public static final String AUDIENCE = "https://api.example.com";
  private static final List<String> ACR = List.of("urn:guardian:acr:1", "urn:guardian:acr:2", "urn:guardian:acr:3");

  /** 401 (con desafío opcional) o 403. */
  public static final class AuthException extends RuntimeException {
    public final int status;
    public final String wwwAuthenticate;

    public AuthException(int status, String wwwAuthenticate) {
      super(status == 401 ? "unauthorized" : "forbidden");
      this.status = status;
      this.wwwAuthenticate = wwwAuthenticate;
    }
  }

  private final DefaultJWTProcessor<SecurityContext> processor = new DefaultJWTProcessor<>();

  public AccessTokenVerifier() throws IOException {
    this(JWKSourceBuilder.<SecurityContext>create(URI.create(ISSUER + "/.well-known/jwks.json").toURL())
        .cache(600_000, 15_000) // TTL de 10 min
        .rateLimited(30_000) // como mucho una descarga cada 30 s (también ante kid desconocido)
        .retrying(true)
        .build(),
      ISSUER, AUDIENCE);
  }

  /** Constructor para pruebas o para otra fuente de claves. */
  public AccessTokenVerifier(JWKSource<SecurityContext> keys, String issuer, String audience) {
    processor.setJWSTypeVerifier(new DefaultJOSEObjectTypeVerifier<>(new JOSEObjectType("at+jwt")));
    processor.setJWSKeySelector(new JWSVerificationKeySelector<>(Set.of(JWSAlgorithm.ES256, JWSAlgorithm.RS256), keys));
    DefaultJWTClaimsVerifier<SecurityContext> claims = new DefaultJWTClaimsVerifier<>(
        new HashSet<>(List.of(audience)), // HashSet: la librería consulta contains(null)
        new JWTClaimsSet.Builder().issuer(issuer).build(), // iss exacto
        new HashSet<>(List.of("exp", "iat", "sub")),
        new HashSet<>(List.of("cnf")));
    claims.setMaxClockSkew(30);
    processor.setJWTClaimsSetVerifier(claims);
  }

  /** Devuelve los claims o lanza AuthException(401). Un fallo al bajar la JWKS lanza 503. */
  public JWTClaimsSet verify(String token) {
    try {
      return processor.process(token, null);
    } catch (ParseException | BadJOSEException e) {
      throw new AuthException(401, "Bearer realm=\"api\"");
    } catch (JOSEException e) {
      throw new AuthException(503, null); // JWKS inaccesible: falla cerrado
    }
  }

  /** 403 si el token no trae el permiso (orders:* cubre orders:read). */
  public static void requirePermission(JWTClaimsSet claims, String required) {
    List<String> granted;
    try {
      granted = claims.getStringListClaim("permissions");
    } catch (ParseException e) {
      granted = null;
    }
    boolean ok = granted != null && granted.stream().anyMatch(g ->
        g.equals(required) || (g.endsWith(":*") && required.startsWith(g.substring(0, g.length() - 1))));
    if (!ok) throw new AuthException(403, null);
  }

  /** 401 con insufficient_user_authentication (RFC 9470) si el acr no alcanza o la autenticación es vieja. */
  public static void requireAcr(JWTClaimsSet claims, String acr, Long maxAgeSeconds) {
    int need = ACR.indexOf(acr);
    int have = -1;
    Long authTime = null;
    try {
      String value = claims.getStringClaim("acr");
      have = value == null ? -1 : ACR.indexOf(value);
      authTime = claims.getLongClaim("auth_time");
    } catch (ParseException e) {
      have = -1;
    }
    boolean stale = maxAgeSeconds != null
        && (authTime == null || System.currentTimeMillis() / 1000 - authTime > maxAgeSeconds);
    if (need < 0 || have < need || stale) {
      String challenge = "Bearer error=\"insufficient_user_authentication\", acr_values=\"" + acr + "\""
          + (maxAgeSeconds == null ? "" : ", max_age=\"" + maxAgeSeconds + "\"");
      throw new AuthException(401, challenge);
    }
  }
}
