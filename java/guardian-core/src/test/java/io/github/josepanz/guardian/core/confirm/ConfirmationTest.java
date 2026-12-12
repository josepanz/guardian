package io.github.josepanz.guardian.core.confirm;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.github.josepanz.guardian.core.GuardianException;
import io.github.josepanz.guardian.core.codec.B64u;
import io.github.josepanz.guardian.core.crypto.EcdsaP256;
import io.github.josepanz.guardian.core.crypto.Ed25519;
import io.github.josepanz.guardian.core.grs.MemoryNonceStore;
import io.github.josepanz.guardian.core.pipeline.CredentialRequest;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/** Prueba de posesión de {@code cnf}: DPoP (RFC 9449) y mTLS (RFC 8705). */
class ConfirmationTest {

  private static final long NOW = 1_700_000_000L;
  private static final String TOKEN = "eyJhbGciOiJFUzI1NiJ9.e30.c2ln";
  private static final String URL = "https://api.example.com/items";

  private KeyPair pair;
  private String jkt;
  private Confirmation.Options options;
  private MemoryNonceStore store;

  private static String json(Map<String, Object> m) {
    StringBuilder sb = new StringBuilder("{");
    boolean first = true;
    for (Map.Entry<String, Object> e : m.entrySet()) {
      if (!first) {
        sb.append(',');
      }
      first = false;
      sb.append('"').append(e.getKey()).append("\":");
      Object v = e.getValue();
      if (v instanceof Map) {
        @SuppressWarnings("unchecked")
        Map<String, Object> nested = (Map<String, Object>) v;
        sb.append(json(nested));
      } else {
        sb.append(v instanceof String ? "\"" + v + "\"" : v);
      }
    }
    return sb.append('}').toString();
  }

  private static byte[] fixed32(BigInteger v) {
    byte[] raw = v.toByteArray();
    byte[] out = new byte[32];
    int len = Math.min(raw.length, 32);
    System.arraycopy(raw, raw.length - len, out, 32 - len, len);
    return out;
  }

  private Map<String, Object> jwk() {
    ECPublicKey pub = (ECPublicKey) pair.getPublic();
    Map<String, Object> jwk = new LinkedHashMap<String, Object>();
    jwk.put("kty", "EC");
    jwk.put("crv", "P-256");
    jwk.put("x", B64u.encode(fixed32(pub.getW().getAffineX())));
    jwk.put("y", B64u.encode(fixed32(pub.getW().getAffineY())));
    return jwk;
  }

  private String proof(
      String typ, String alg, String htm, String htu, long iat, String jti, String ath) {
    Map<String, Object> h = new LinkedHashMap<String, Object>();
    h.put("typ", typ);
    h.put("alg", alg);
    h.put("jwk", jwk());
    Map<String, Object> p = new LinkedHashMap<String, Object>();
    p.put("htm", htm);
    p.put("htu", htu);
    p.put("iat", Long.valueOf(iat));
    p.put("jti", jti);
    if (ath != null) {
      p.put("ath", ath);
    }
    String input =
        B64u.encode(json(h).getBytes(StandardCharsets.UTF_8))
            + "."
            + B64u.encode(json(p).getBytes(StandardCharsets.UTF_8));
    byte[] sig = EcdsaP256.sign(pair.getPrivate(), input.getBytes(StandardCharsets.US_ASCII));
    return input + "." + B64u.encode(sig);
  }

  private String good(String jti) {
    return proof("dpop+jwt", "ES256", "GET", URL, NOW, jti, Dpop.sha256B64u(TOKEN));
  }

  private static CredentialRequest request(String... dpopHeaders) {
    List<String[]> h = new ArrayList<String[]>();
    h.add(new String[] {"Host", "api.example.com"});
    for (String d : dpopHeaders) {
      h.add(new String[] {"DPoP", d});
    }
    return new CredentialRequest("GET", "/items?x=1", h, () -> new byte[0], "1.2.3.4");
  }

  private static Map<String, Object> cnfOf(String key, Object value) {
    Map<String, Object> cnf = new LinkedHashMap<String, Object>();
    cnf.put(key, value);
    return Collections.<String, Object>singletonMap("cnf", cnf);
  }

  private void check(Map<String, Object> claims, CredentialRequest r) {
    Confirmation.assertConfirmation(claims, TOKEN, r, NOW, options);
  }

  @BeforeEach
  void up() throws Exception {
    KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
    g.initialize(new ECGenParameterSpec("secp256r1"));
    pair = g.generateKeyPair();
    store = new MemoryNonceStore(() -> NOW);
    options =
        new Confirmation.Options(new Confirmation.DpopConfig(store, 60, null), r -> "cert-tp");
    // Una prueba válida revela su thumbprint (jkt).
    jkt = Dpop.verify(good("probe"), "GET", URL, NOW, 60, TOKEN).jkt();
  }

  @Test
  void sinCnfNoExigeNada() {
    check(Collections.<String, Object>emptyMap(), request());
  }

  @Test
  void aceptaUnaPruebaDpopValidaYRechazaSuReplay() {
    check(cnfOf("jkt", jkt), request(good("j1")));
    assertThatThrownBy(() -> check(cnfOf("jkt", jkt), request(good("j1"))))
        .hasFieldOrPropertyWithValue("code", "DPOP_REPLAYED");
    check(cnfOf("jkt", jkt), request(good("j2")));
  }

  @Test
  void rechazaPruebaAusenteDuplicadaOLigadaAOtraClave() {
    assertThatThrownBy(() -> check(cnfOf("jkt", jkt), request()))
        .hasFieldOrPropertyWithValue("code", "DPOP_MISSING");
    assertThatThrownBy(() -> check(cnfOf("jkt", jkt), request(good("a"), good("b"))))
        .hasFieldOrPropertyWithValue("code", "DPOP_MULTIPLE");
    assertThatThrownBy(() -> check(cnfOf("jkt", "otro-thumbprint"), request(good("c"))))
        .hasFieldOrPropertyWithValue("code", "DPOP_KEY_MISMATCH");
  }

  @Test
  void rechazaLosDefectosDeLaPrueba() {
    String ath = Dpop.sha256B64u(TOKEN);
    String evil = "https://evil.example.com/items";
    Object[][] cases = {
      {proof("JWT", "ES256", "GET", URL, NOW, "t1", ath), "DPOP_BAD_TYP"},
      {proof("dpop+jwt", "RS256", "GET", URL, NOW, "t2", ath), "DPOP_BAD_ALG"},
      {proof("dpop+jwt", "ES256", "POST", URL, NOW, "t3", ath), "DPOP_BAD_HTM"},
      {proof("dpop+jwt", "ES256", "GET", evil, NOW, "t4", ath), "DPOP_BAD_HTU"},
      {proof("dpop+jwt", "ES256", "GET", URL, NOW - 61, "t5", ath), "DPOP_STALE"},
      {proof("dpop+jwt", "ES256", "GET", URL, NOW + 61, "t6", ath), "DPOP_STALE"},
      {proof("dpop+jwt", "ES256", "GET", URL, NOW, "t7", Dpop.sha256B64u("otro")), "DPOP_BAD_ATH"},
      {proof("dpop+jwt", "ES256", "GET", URL, NOW, "t8", null), "DPOP_BAD_ATH"},
      {"no.es", "DPOP_BAD_FORMAT"},
    };
    for (Object[] c : cases) {
      assertThatThrownBy(() -> check(cnfOf("jkt", jkt), request((String) c[0])))
          .as((String) c[1])
          .hasFieldOrPropertyWithValue("code", c[1]);
    }
  }

  @Test
  void rechazaUnaFirmaAlteradaYUnaJwkConMiembroPrivado() {
    String[] parts = good("s1").split("\\.");
    byte[] sig = B64u.decode(parts[2]);
    sig[0] ^= 1;
    String tampered = parts[0] + "." + parts[1] + "." + B64u.encode(sig);
    assertThatThrownBy(() -> check(cnfOf("jkt", jkt), request(tampered)))
        .hasFieldOrPropertyWithValue("code", "DPOP_INVALID_SIGNATURE");
    Map<String, Object> jw = jwk();
    jw.put("d", "AAAA");
    String header =
        B64u.encode(
            ("{\"typ\":\"dpop+jwt\",\"alg\":\"ES256\",\"jwk\":" + json(jw) + "}")
                .getBytes(StandardCharsets.UTF_8));
    String forged = header + "." + parts[1] + "." + parts[2];
    assertThatThrownBy(() -> check(cnfOf("jkt", jkt), request(forged)))
        .hasFieldOrPropertyWithValue("code", "DPOP_BAD_JWK");
  }

  @Test
  void aceptaEdDsaYCalculaElThumbprintDeRfc7638() {
    byte[] seed = new byte[32];
    Arrays.fill(seed, (byte) 7);
    byte[] pub = Ed25519.publicKey(seed);
    String header =
        B64u.encode(
            ("{\"typ\":\"dpop+jwt\",\"alg\":\"EdDSA\",\"jwk\":{\"kty\":\"OKP\","
                    + "\"crv\":\"Ed25519\",\"x\":\""
                    + B64u.encode(pub)
                    + "\"}}")
                .getBytes(StandardCharsets.UTF_8));
    String payload =
        B64u.encode(
            ("{\"htm\":\"GET\",\"htu\":\""
                    + URL
                    + "\",\"iat\":"
                    + NOW
                    + ",\"jti\":\"ed1\",\"ath\":\""
                    + Dpop.sha256B64u(TOKEN)
                    + "\"}")
                .getBytes(StandardCharsets.UTF_8));
    byte[] signed =
        Ed25519.sign(seed, (header + "." + payload).getBytes(StandardCharsets.US_ASCII));
    Dpop.Verified v =
        Dpop.verify(header + "." + payload + "." + B64u.encode(signed), "GET", URL, NOW, 60, TOKEN);
    assertThat(v.jkt())
        .isEqualTo(
            Dpop.sha256B64u(
                "{\"crv\":\"Ed25519\",\"kty\":\"OKP\",\"x\":\"" + B64u.encode(pub) + "\"}"));
  }

  @Test
  void elHtuIgnoraQueryYPuertoPorDefecto() {
    assertThat(Dpop.normalizeHtu("HTTPS://API.example.com:443/items?x=1#f"))
        .isEqualTo("https://api.example.com/items");
    assertThat(Dpop.normalizeHtu("https://api.example.com:8443"))
        .isEqualTo("https://api.example.com:8443/");
    assertThatThrownBy(() -> Dpop.normalizeHtu("/relativa")).isInstanceOf(GuardianException.class);
  }

  @Test
  void sinStoreDisponibleDpopFallaCerradoCon503() {
    Confirmation.Options broken =
        new Confirmation.Options(
            new Confirmation.DpopConfig(
                (k, t) -> {
                  throw new IllegalStateException("caído");
                },
                60,
                null),
            null);
    assertThatThrownBy(
            () ->
                Confirmation.assertConfirmation(
                    cnfOf("jkt", jkt), TOKEN, request(good("x1")), NOW, broken))
        .hasFieldOrPropertyWithValue("code", "STORE_UNAVAILABLE");
  }

  @Test
  void mtlsComparaElThumbprintYFallaCerrado() {
    Map<String, Object> ok = cnfOf("x5t#S256", "cert-tp");
    check(ok, request());
    Map<String, Object> bad = cnfOf("x5t#S256", "otro");
    assertThatThrownBy(() -> check(bad, request()))
        .hasFieldOrPropertyWithValue("code", "MTLS_KEY_MISMATCH");
    Confirmation.Options noCert = new Confirmation.Options(null, r -> null);
    assertThatThrownBy(() -> Confirmation.assertConfirmation(ok, TOKEN, request(), NOW, noCert))
        .hasFieldOrPropertyWithValue("code", "MTLS_NO_CERTIFICATE");
    assertThatThrownBy(() -> Confirmation.assertConfirmation(ok, TOKEN, request(), NOW, null))
        .hasFieldOrPropertyWithValue("code", "TOKEN_BOUND_UNSUPPORTED");
  }

  @Test
  void cnfConAmbosMiembrosExigeLasDosPruebasYUnoDesconocidoSeRechaza() {
    Map<String, Object> cnf = new LinkedHashMap<String, Object>();
    cnf.put("jkt", jkt);
    cnf.put("x5t#S256", "cert-tp");
    Map<String, Object> both = Collections.<String, Object>singletonMap("cnf", cnf);
    check(both, request(good("b1")));
    Map<String, Object> cnfBad = new LinkedHashMap<String, Object>(cnf);
    cnfBad.put("x5t#S256", "mal");
    Map<String, Object> mismatched = Collections.<String, Object>singletonMap("cnf", cnfBad);
    assertThatThrownBy(() -> check(mismatched, request(good("b2"))))
        .hasFieldOrPropertyWithValue("code", "MTLS_KEY_MISMATCH");
    assertThatThrownBy(() -> check(cnfOf("xyz", "1"), request()))
        .hasFieldOrPropertyWithValue("code", "TOKEN_BOUND_UNSUPPORTED");
    assertThatThrownBy(
            () ->
                Confirmation.assertConfirmation(
                    cnfOf("jkt", jkt), TOKEN, request(good("b3")), NOW, null))
        .hasFieldOrPropertyWithValue("code", "TOKEN_BOUND_UNSUPPORTED");
  }
}
