package com.example.plain;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import io.github.josepanz.guardian.core.codec.Hex;
import io.github.josepanz.guardian.core.gak.ApiKeyRecord;
import io.github.josepanz.guardian.core.gak.ApiKeyValidator;
import io.github.josepanz.guardian.core.gak.Gak1;
import io.github.josepanz.guardian.core.gak.GeneratedApiKey;
import io.github.josepanz.guardian.core.gkd.EnvMasterKeyProvider;
import io.github.josepanz.guardian.core.gkd.Keyring;
import io.github.josepanz.guardian.core.gkd.Purpose;
import io.github.josepanz.guardian.core.gkd.VersionState;
import io.github.josepanz.guardian.core.grs.Grs1;
import io.github.josepanz.guardian.core.grs.Grs1Key;
import io.github.josepanz.guardian.core.grs.Grs1Request;
import io.github.josepanz.guardian.core.grs.Grs1Verifier;
import io.github.josepanz.guardian.core.grs.MemoryNonceStore;
import io.github.josepanz.guardian.core.pq.HybridJws;
import io.github.josepanz.guardian.core.pq.MlDsa65;
import io.github.josepanz.guardian.core.pipeline.Credential;
import io.github.josepanz.guardian.core.pipeline.CredentialPipeline;
import io.github.josepanz.guardian.core.pipeline.CredentialRequest;
import io.github.josepanz.guardian.core.pipeline.CredentialType;
import io.github.josepanz.guardian.core.pipeline.CredentialVerifier;
import io.github.josepanz.guardian.core.pipeline.DefaultPrincipalResolver;
import io.github.josepanz.guardian.core.pipeline.Extractors;
import io.github.josepanz.guardian.core.pipeline.Principal;
import io.github.josepanz.guardian.core.pipeline.VerifiedCredential;
import io.github.josepanz.guardian.core.pq.PqProfile;
import io.github.josepanz.guardian.core.token.AccessTokenClaims;
import io.github.josepanz.guardian.core.token.AccessTokenSigner;
import io.github.josepanz.guardian.core.token.AccessTokenVerifier;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Collections;
import java.util.Date;
import java.util.HashMap;
import java.util.Map;
import java.util.function.Supplier;

/**
 * Solo guardian-core, sin auth-server: claves derivadas GKD-1 de una master key, JWT ES256, API key
 * GAK-1, request firmado GRS-1 y JWS híbrido (ES256 + ML-DSA-65). Corre en Java 8 o superior.
 */
public final class CoreOnlyMain {

  public static void main(String[] args) throws Exception {
    // 1. Master key: en producción sale de GUARDIAN_ROOT_V1 (hex de 32+ bytes) o de un archivo/HSM.
    Map<String, String> env = new HashMap<String, String>(System.getenv());
    if (!env.containsKey("GUARDIAN_ROOT_V1")) {
      byte[] random = new byte[32];
      new SecureRandom().nextBytes(random);
      env.put("GUARDIAN_ROOT_V1", Hex.encode(random)); // solo para correr el ejemplo
    }
    byte[] root = new EnvMasterKeyProvider("GUARDIAN_ROOT", env).load(1);
    try (Keyring keyring = Keyring.builder().add(1, root, VersionState.ACTIVE).build()) {
      derivedKeys(keyring);
      jwt();
      apiKey(keyring);
      signedRequest(keyring);
      hybridJws();
    }
  }

  /** GKD-1: cada propósito y contexto da una clave distinta; la master key nunca se usa directa. */
  static void derivedKeys(Keyring keyring) {
    byte[] csrfKey = keyring.deriveForIssue(Purpose.CSRF, 1, "tenant:acme");
    byte[] otherTenant = keyring.deriveForIssue(Purpose.CSRF, 1, "tenant:globex");
    System.out.println("GKD-1: claves distintas por tenant = " + !Arrays.equals(csrfKey, otherTenant));
  }

  /** JWT de acceso ES256 (typ at+jwt) firmado y verificado con las clases del core. */
  static void jwt() throws Exception {
    ECKey key =
        new ECKeyGenerator(Curve.P_256)
            .keyID("k1")
            .algorithm(JWSAlgorithm.ES256)
            .generate();
    long now = System.currentTimeMillis() / 1000L;
    JWTClaimsSet claims =
        new JWTClaimsSet.Builder()
            .issuer("https://auth.example.com")
            .audience("api://orders")
            .subject("user-1")
            .jwtID("jti-1")
            .issueTime(new Date(now * 1000L))
            .notBeforeTime(new Date(now * 1000L))
            .expirationTime(new Date((now + 300) * 1000L))
            .claim("tid", "acme")
            .claim("client_id", "web")
            .claim("scope", "items:read")
            .claim("permissions", Arrays.asList("users:read"))
            .build();
    String token = new AccessTokenSigner(key).sign(claims);

    AccessTokenVerifier verifier =
        new AccessTokenVerifier(new JWKSet(key.toPublicJWK()), "https://auth.example.com", "api://orders", 0);
    AccessTokenClaims verified = verifier.verify(token, now);
    System.out.println("JWT: sub=" + verified.subject() + " tid=" + verified.tenantId());

    // El mismo verificador dentro del pipeline: así lo usan los filtros servlet y los starters.
    CredentialPipeline pipeline =
        new CredentialPipeline(
            Arrays.asList(Extractors.bearer()),
            Arrays.<CredentialVerifier>asList(new InMemoryJwtVerifier(verifier)),
            new DefaultPrincipalResolver());
    CredentialRequest request =
        new CredentialRequest(
            "GET",
            "/items",
            Collections.singletonList(new String[] {"Authorization", "Bearer " + token}),
            new Supplier<byte[]>() {
              @Override
              public byte[] get() {
                return new byte[0];
              }
            },
            "203.0.113.7");
    Principal principal = pipeline.authenticate(request, now);
    System.out.println(
        "Pipeline: " + principal.subject() + " scopes=" + principal.scopes()
            + " permisos=" + principal.permissions());
  }

  /** Verificador propio del tipo bearer: valida con un JWKSet en memoria, sin servir una JWKS. */
  static final class InMemoryJwtVerifier implements CredentialVerifier {
    private final AccessTokenVerifier verifier;

    InMemoryJwtVerifier(AccessTokenVerifier verifier) {
      this.verifier = verifier;
    }

    @Override
    public String type() {
      return CredentialType.BEARER;
    }

    @Override
    public VerifiedCredential verify(Credential credential, long now) {
      String token = new String(credential.value(), StandardCharsets.US_ASCII);
      return new VerifiedCredential(type(), verifier.verify(token, now).all());
    }
  }

  /** GAK-1: se emite una key derivada (sin guardar el secreto) y se valida contra un registro. */
  static void apiKey(Keyring keyring) {
    GeneratedApiKey generated = Gak1.generate(keyring, "gdn", "live", 1, "acme", "billing", 1);
    final ApiKeyRecord record =
        new ApiKeyRecord(generated.kid(), "live", 1, "acme", "billing", 1, "active", null, null);
    ApiKeyValidator validator =
        new ApiKeyValidator(
            keyring,
            "gdn",
            "live",
            new ApiKeyValidator.Registry() {
              @Override
              public ApiKeyRecord find(String kid) {
                return record.kid().equals(kid) ? record : null; // tu base de datos
              }
            });
    ApiKeyValidator.ApiKeyValidation ok =
        validator.validate(generated.key(), System.currentTimeMillis() / 1000L);
    System.out.println("GAK-1: client=" + ok.record().client() + " generación=" + ok.generation());
    generated.wipe();
  }

  /** GRS-1: firma HMAC con una clave derivada de la master key y verificación con anti-replay. */
  static void signedRequest(Keyring keyring) {
    byte[] hmac = Grs1.webhookKey(keyring, 1, "acme", "endpoint-1");
    Grs1Key key = Grs1Key.hmac(hmac);
    Grs1Request request =
        new Grs1Request(
            "POST",
            "/events?b=2&a=1",
            Collections.singletonList(new String[] {"host", "api.example.com"}),
            "{\"ok\":true}".getBytes(StandardCharsets.UTF_8));
    long now = System.currentTimeMillis() / 1000L;
    Grs1.Signed signed = Grs1.sign(key, "endpoint-1", now, request, Arrays.asList("host"));

    Map<String, Grs1Key> keys = new HashMap<String, Grs1Key>();
    keys.put("endpoint-1", key);
    Grs1Verifier verifier = new Grs1Verifier(keys, 300, new MemoryNonceStore());
    Grs1Verifier.Result result = verifier.verify(request, signed.authorization(), now);
    System.out.println("GRS-1: firmó " + result.kid());
  }

  /** Perfil post-cuántico híbrido: el token lleva ES256 y ML-DSA-65 y se exigen las dos. */
  static void hybridJws() throws Exception {
    ECKey es = new ECKeyGenerator(Curve.P_256).keyID("es-1").generate();
    byte[] seed = new byte[32];
    new SecureRandom().nextBytes(seed);
    final byte[] pqPublic = MlDsa65.keyPairFromSeed(seed).publicKey();
    byte[] payload = "{\"sub\":\"user-1\"}".getBytes(StandardCharsets.UTF_8);

    String jws =
        HybridJws.signJson(
            payload,
            "at+jwt",
            HybridJws.EsSigner.of("es-1", es.toECPrivateKey()),
            HybridJws.PqSigner.of("pq-1", seed));

    final byte[] x = es.getX().decode();
    final byte[] y = es.getY().decode();
    HybridJws.Verified verified =
        HybridJws.verify(
            jws,
            PqProfile.HYBRID,
            new HybridJws.KeyResolver() {
              @Override
              public HybridJws.VerifyKey resolve(String kid) {
                if ("es-1".equals(kid)) {
                  return HybridJws.VerifyKey.es256(x, y);
                }
                return "pq-1".equals(kid) ? HybridJws.VerifyKey.mlDsa65(pqPublic) : null;
              }
            });
    System.out.println("PQ híbrido: algoritmos verificados = " + verified.algorithms());
  }

  private CoreOnlyMain() {}
}
