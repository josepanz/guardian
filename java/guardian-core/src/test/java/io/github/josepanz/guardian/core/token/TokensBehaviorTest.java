package io.github.josepanz.guardian.core.token;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import io.github.josepanz.guardian.core.GuardianException;
import io.github.josepanz.guardian.core.gkd.Keyring;
import io.github.josepanz.guardian.core.gkd.VersionState;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import org.junit.jupiter.api.Test;

/**
 * Comportamiento de tokens más allá de los vectores: concurrencia del refresh, firma ES256 y
 * ausencia de fugas.
 */
class TokensBehaviorTest {

  private static final byte[] ROOT = new byte[32];

  private final Keyring keyring = Keyring.builder().add(1, ROOT, VersionState.ACTIVE).build();

  @Test
  void conUsoConcurrenteDelMismoRefreshGanaUnoSoloYLaFamiliaQuedaRevocada() throws Exception {
    final RefreshRotation rotation = new RefreshRotation(keyring, 1, 86400, 3600);
    final char[] first = RefreshTokens.generate();
    rotation.register(first, "fam", 1000);
    int threads = 8;
    ExecutorService pool = Executors.newFixedThreadPool(threads);
    final CountDownLatch start = new CountDownLatch(1);
    List<Future<String>> results = new ArrayList<Future<String>>();
    for (int i = 0; i < threads; i++) {
      results.add(
          pool.submit(
              new Callable<String>() {
                @Override
                public String call() throws Exception {
                  start.await();
                  try {
                    rotation.rotate(first, RefreshTokens.generate(), 1100);
                    return "accepted";
                  } catch (GuardianException e) {
                    return e.getCode();
                  }
                }
              }));
    }
    start.countDown();
    int accepted = 0;
    int reuse = 0;
    for (Future<String> f : results) {
      String r = f.get();
      if ("accepted".equals(r)) {
        accepted++;
      } else if ("REUSE_DETECTED".equals(r) || "FAMILY_REVOKED".equals(r)) {
        // El primer reuso revoca la familia; los que llegan después ven la familia revocada.
        reuse++;
      }
    }
    pool.shutdown();
    assertThat(accepted).isEqualTo(1);
    assertThat(reuse).isEqualTo(threads - 1);
    assertThatThrownBy(() -> rotation.rotate(first, RefreshTokens.generate(), 1200))
        .extracting("code")
        .isEqualTo("FAMILY_REVOKED");
  }

  @Test
  void elRefreshGeneradoTieneElFormatoYElHashNoLoContiene() {
    char[] token = RefreshTokens.generate();
    assertThat(new String(token)).startsWith("grt1_").hasSize(48);
    String hash = RefreshTokens.hash(keyring, 1, token);
    assertThat(hash).doesNotContain(new String(token).substring(5));
  }

  @Test
  void firmaES256ConTypYKidYLaVerificacionLaAcepta() throws Exception {
    ECKey key =
        new ECKeyGenerator(Curve.P_256)
            .keyID("k1")
            .algorithm(com.nimbusds.jose.JWSAlgorithm.ES256)
            .generate();
    AccessTokenSigner signer = new AccessTokenSigner(key);
    long now = System.currentTimeMillis() / 1000L;
    JWTClaimsSet claims =
        new JWTClaimsSet.Builder()
            .issuer("https://auth.example.com")
            .audience("api://orders")
            .subject("user-1")
            .jwtID("j-1")
            .issueTime(new Date(now * 1000))
            .notBeforeTime(new Date(now * 1000))
            .expirationTime(new Date((now + 300) * 1000))
            .claim("tid", "t1")
            .claim("client_id", "c1")
            .build();
    String token = signer.sign(claims);

    AccessTokenVerifier verifier =
        new AccessTokenVerifier(
            new JWKSet(key.toPublicJWK()), "https://auth.example.com", "api://orders", 0);
    AccessTokenClaims verified = verifier.verify(token, now);
    assertThat(verified.subject()).isEqualTo("user-1");
    assertThat(verified.tenantId()).isEqualTo("t1");
    assertThat(verified.clientId()).isEqualTo("c1");

    // Firma alterada: un solo carácter del tercer segmento.
    String[] parts = token.split("\\.");
    String tampered = parts[0] + "." + parts[1] + "." + flip(parts[2]);
    assertThatThrownBy(() -> verifier.verify(tampered, now))
        .extracting("code")
        .isEqualTo("INVALID_SIGNATURE");
  }

  @Test
  void elVerificadorExigeIssuerYAudience() {
    JWKSet empty = new JWKSet();
    assertThatThrownBy(() -> new AccessTokenVerifier(empty, "", "aud", 0))
        .isInstanceOf(GuardianException.class);
    assertThatThrownBy(() -> new AccessTokenVerifier(empty, "iss", null, 0))
        .isInstanceOf(GuardianException.class);
  }

  @Test
  void unaClaveSinAlgDeclaradoNoSirveParaVerificar() throws Exception {
    ECKey withoutAlg = new ECKeyGenerator(Curve.P_256).keyID("k9").generate();
    AccessTokenSigner signer = new AccessTokenSigner(withoutAlg);
    String token = signer.sign(new JWTClaimsSet.Builder().subject("x").build());
    AccessTokenVerifier verifier =
        new AccessTokenVerifier(new JWKSet(withoutAlg.toPublicJWK()), "iss", "aud", 0);
    assertThatThrownBy(() -> verifier.verify(token, 0)).extracting("code").isEqualTo("UNKNOWN_KID");
  }

  private static String flip(String b64) {
    char c = b64.charAt(2);
    char swapped = c == 'A' ? 'B' : 'A';
    return b64.substring(0, 2) + swapped + b64.substring(3);
  }
}
