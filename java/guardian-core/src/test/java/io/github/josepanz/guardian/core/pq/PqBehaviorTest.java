package io.github.josepanz.guardian.core.pq;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.josepanz.guardian.core.GuardianException;
import io.github.josepanz.guardian.core.codec.B64u;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.ECPublicKey;
import java.util.Arrays;
import java.util.Map;
import org.junit.jupiter.api.Test;

/** Comportamiento de perfiles, GHE-1, ML-DSA, SLH-DSA, JWK AKP y JWS híbrido (ida y vuelta). */
class PqBehaviorTest {

  private static String code(Runnable r) {
    try {
      r.run();
    } catch (GuardianException e) {
      return e.getCode();
    }
    return "OK";
  }

  private static byte[] bytes(String s) {
    return s.getBytes(StandardCharsets.UTF_8);
  }

  private static byte[] fixed32(java.math.BigInteger v) {
    byte[] raw = v.toByteArray();
    byte[] out = new byte[32];
    int n = Math.min(raw.length, 32);
    System.arraycopy(raw, raw.length - n, out, 32 - n, n);
    return out;
  }

  @Test
  void elRegistroDePerfilesYLaPoliticaSeResuelven() {
    assertThat(PqProfile.CLASSIC.signatureAlgs()).containsExactly(JwsAlg.ES256);
    assertThat(PqProfile.HYBRID.signatureAlgs()).containsExactly(JwsAlg.ES256, JwsAlg.ML_DSA_65);
    assertThat(PqProfile.HYBRID.kemIds()).containsExactly(KemId.XWING);
    assertThat(PqProfile.PQ.kemIds()).containsExactly(KemId.MLKEM1024);
    assertThat(PqProfile.CLASSIC.kemIds()).isEmpty();
    assertThat(PqProfile.parse("hybrid")).isEqualTo(PqProfile.HYBRID);
    assertThat(code(() -> PqProfile.parse("turbo"))).isEqualTo("UNKNOWN_PROFILE");
    assertThat(code(() -> JwsAlg.parse("none"))).isEqualTo("UNSUPPORTED_ALG");
    assertThat(code(() -> KemId.parse("x"))).isEqualTo("UNKNOWN_KEM");

    PqPolicy empty = PqPolicy.builder().build();
    assertThat(empty.resolve(null, null)).isEqualTo(PqProfile.CLASSIC);
    assertThat(empty.resolve("acme", "c1")).isEqualTo(PqProfile.CLASSIC);
    PqPolicy p =
        PqPolicy.builder()
            .defaultProfile(PqProfile.HYBRID)
            .tenant("acme", PqProfile.PQ)
            .tenant("beta", PqProfile.CLASSIC)
            .client("acme", "c1", PqProfile.CLASSIC)
            .build();
    assertThat(p.resolve(null, null)).isEqualTo(PqProfile.HYBRID);
    assertThat(p.resolve("zeta", null)).isEqualTo(PqProfile.HYBRID);
    assertThat(p.resolve("acme", null)).isEqualTo(PqProfile.PQ);
    assertThat(p.resolve("acme", "c2")).isEqualTo(PqProfile.PQ);
    assertThat(p.resolve("acme", "c1")).isEqualTo(PqProfile.CLASSIC);
    assertThat(p.resolve("beta", "x")).isEqualTo(PqProfile.CLASSIC);
    assertThat(p.resolve(null, "c1")).isEqualTo(PqProfile.HYBRID);
  }

  @Test
  void laDeteccionNativaNoRompe() {
    PqBackend.NativeSupport n = PqBackend.detectNative();
    // JDK 8-21: sin soporte nativo; JDK 24+: true. Solo se exige que responda.
    assertThat(n.mlKem() || !n.mlKem()).isTrue();
    assertThat(n.mlDsa() || !n.mlDsa()).isTrue();
  }

  @Test
  void ghe1RoundTripPorKemYContexto() {
    for (KemId kem : KemId.values()) {
      Ghe1.KeyPair kp = Ghe1.generateKeyPair(kem);
      assertThat(Ghe1.publicKey(kem, kp.privateKey())).isEqualTo(kp.publicKey());
      String a = Ghe1.seal(kem, kp.publicKey(), "ctx:a", bytes("hola"));
      String b = Ghe1.seal(kem, kp.publicKey(), "ctx:a", bytes("hola"));
      assertThat(a).isNotEqualTo(b);
      assertThat(Ghe1.kemId(a)).isEqualTo(kem.wire());
      assertThat(Ghe1.open(a, kp.privateKey(), "ctx:a")).isEqualTo(bytes("hola"));
      assertThat(code(() -> Ghe1.open(a, kp.privateKey(), "ctx:b"))).isEqualTo("DECRYPT_FAILED");
      assertThat(kp.toString()).doesNotContain("privateKey=[");
    }
  }

  @Test
  void ghe1LosPerfilesRestringenElKem() {
    final Ghe1.KeyPair x = Ghe1.generateKeyPair(KemId.XWING);
    final Ghe1.KeyPair m = Ghe1.generateKeyPair(KemId.MLKEM1024);
    assertThat(Ghe1.seal(KemId.XWING, x.publicKey(), "c", new byte[0], PqProfile.HYBRID))
        .isNotEmpty();
    assertThat(code(() -> Ghe1.seal(KemId.XWING, x.publicKey(), "c", new byte[0], PqProfile.PQ)))
        .isEqualTo("KEM_NOT_ALLOWED");
    assertThat(
            code(() -> Ghe1.seal(KemId.XWING, x.publicKey(), "c", new byte[0], PqProfile.CLASSIC)))
        .isEqualTo("PROFILE_FORBIDS");
    final String env = Ghe1.seal(KemId.MLKEM1024, m.publicKey(), "c", new byte[0], PqProfile.PQ);
    assertThat(Ghe1.open(env, m.privateKey(), "c", PqProfile.PQ)).isEmpty();
    assertThat(code(() -> Ghe1.open(env, m.privateKey(), "c", PqProfile.HYBRID)))
        .isEqualTo("KEM_NOT_ALLOWED");
    assertThat(code(() -> Ghe1.open(env, m.privateKey(), "c", PqProfile.CLASSIC)))
        .isEqualTo("PROFILE_FORBIDS");
    assertThat(code(() -> Ghe1.kemId("ghe1.a.b"))).isEqualTo("BAD_FORMAT");
    assertThat(code(() -> Ghe1.publicKey(KemId.XWING, new byte[5]))).isEqualTo("BAD_KEY_LENGTH");
    assertThat(code(() -> Ghe1.seal(KemId.XWING, x.publicKey(), "", new byte[1])))
        .isEqualTo("INVALID_CONTEXT");
    assertThat(code(() -> Ghe1.seal(KemId.XWING, x.publicKey(), "a\nb", new byte[1])))
        .isEqualTo("INVALID_CONTEXT");
    assertThat(code(() -> Ghe1.seal(KemId.XWING, new byte[4], "c", new byte[1])))
        .isEqualTo("BAD_KEY_LENGTH");
  }

  @Test
  void mlKemYXWingRechazanEntradasInvalidas() {
    assertThat(code(() -> MlKem.keygen("ML-KEM-512", new byte[64])))
        .isEqualTo("UNKNOWN_PARAMETER_SET");
    assertThat(code(() -> MlKem.keygen("ML-KEM-768", new byte[63]))).isEqualTo("BAD_KEY_LENGTH");
    assertThat(code(() -> MlKem.encaps("ML-KEM-768", new byte[10]))).isEqualTo("BAD_KEY");
    assertThat(code(() -> MlKem.decaps("ML-KEM-768", new byte[10], new byte[10])))
        .isEqualTo("BAD_CIPHERTEXT");
    MlKem.KeyPair kp = MlKem.keygen("ML-KEM-768", new byte[64]);
    MlKem.Encapsulation e = MlKem.encaps("ML-KEM-768", kp.encapsulationKey());
    assertThat(MlKem.decaps("ML-KEM-768", kp.decapsulationKey(), e.ciphertext()))
        .isEqualTo(e.sharedSecret());
    assertThat(e.toString()).doesNotContain("[B@");

    byte[] seed = new byte[32];
    Arrays.fill(seed, (byte) 7);
    byte[] pk = XWing.publicKey(seed);
    XWing.Encapsulation enc = XWing.encapsulate(pk);
    assertThat(XWing.decapsulate(enc.ciphertext(), seed)).isEqualTo(enc.sharedSecret());
    byte[] bad = enc.ciphertext();
    bad[3] ^= 1;
    assertThat(XWing.decapsulate(bad, seed)).isNotEqualTo(enc.sharedSecret());
    byte[] zeroX = enc.ciphertext();
    Arrays.fill(zeroX, 1088, 1120, (byte) 0);
    assertThat(code(() -> XWing.decapsulate(zeroX, seed))).isEqualTo("DECRYPT_FAILED");
    assertThat(code(() -> XWing.publicKey(new byte[5]))).isEqualTo("BAD_KEY_LENGTH");
  }

  @Test
  void mlDsaFirmaAleatoriaYValidaciones() {
    byte[] seed = MlDsa65.generateSeed();
    byte[] pub = MlDsa65.keyPairFromSeed(seed).publicKey();
    byte[] m = bytes("m");
    byte[] a = MlDsa65.sign(seed, m);
    byte[] b = MlDsa65.sign(seed, m);
    assertThat(a).isNotEqualTo(b); // hedged: nunca se comparan bytes de una firma de producción
    assertThat(MlDsa65.verify(pub, m, a)).isTrue();
    assertThat(MlDsa65.verify(pub, bytes("n"), a)).isFalse();
    assertThat(MlDsa65.verify(pub, m, a, bytes("ctx"))).isFalse();
    assertThat(MlDsa65.signDeterministic(seed, m, new byte[0]))
        .isEqualTo(MlDsa65.signDeterministic(seed, m, new byte[0]));
    assertThat(code(() -> MlDsa65.keyPairFromSeed(new byte[31]))).isEqualTo("BAD_KEY_LENGTH");
    assertThat(code(() -> MlDsa65.sign(seed, m, new byte[256]))).isEqualTo("INVALID_CONTEXT");
    assertThat(MlDsa65.verify(Arrays.copyOf(pub, 10), m, a)).isFalse();
    assertThat(MlDsa65.verify(pub, m, Arrays.copyOf(a, 10))).isFalse();
    assertThat(MlDsa65.verify(pub, m, a, new byte[256])).isFalse();
    byte[] junk = new byte[MlDsa65.PUBLIC_KEY_LENGTH];
    Arrays.fill(junk, (byte) 0xFF);
    assertThat(MlDsa65.verify(junk, m, a)).isFalse();
    assertThat(MlDsa65.keyPairFromSeed(seed).toString()).doesNotContain("[B@");
  }

  @Test
  void jwkAkpIdaYVueltaYRechazos() {
    byte[] seed = MlDsa65.generateSeed();
    Map<String, Object> priv = Akp.privateJwk(seed, "k1");
    Akp.Imported imp = Akp.importJwk(priv);
    assertThat(imp.seed()).isEqualTo(seed);
    assertThat(imp.thumbprint()).isEqualTo(Akp.importJwk(Akp.publicJwk(seed, "otro")).thumbprint());
    assertThat(Akp.importJwk(Akp.publicJwk(seed, "k")).seed()).isNull();
    assertThat(imp.toString()).contains("seed=***");
    assertThat(code(() -> Akp.importJwk(null))).isEqualTo("UNSUPPORTED_KEY");
    Map<String, Object> noPub = Akp.publicJwk(seed, "k");
    noPub.put("pub", 5);
    assertThat(code(() -> Akp.importJwk(noPub))).isEqualTo("BAD_KEY");
    Map<String, Object> badPriv = Akp.privateJwk(seed, "k");
    badPriv.put("priv", 5);
    assertThat(code(() -> Akp.importJwk(badPriv))).isEqualTo("BAD_KEY");
    Map<String, Object> shortPriv = Akp.privateJwk(seed, "k");
    shortPriv.put("priv", B64u.encode(new byte[31]));
    assertThat(code(() -> Akp.importJwk(shortPriv))).isEqualTo("BAD_KEY_LENGTH");
    Map<String, Object> other = Akp.privateJwk(seed, "k");
    other.put("priv", Akp.privateJwk(MlDsa65.generateSeed(), "z").get("priv"));
    assertThat(code(() -> Akp.importJwk(other))).isEqualTo("KEY_MISMATCH");
  }

  @Test
  void slhDsaFirmaYVerifica() {
    byte[] seed = new byte[SlhDsa128s.SEED_LENGTH];
    Arrays.fill(seed, (byte) 9);
    SlhDsa128s.KeyPair kp = SlhDsa128s.keygen(seed);
    byte[] msg = bytes("raíz de confianza");
    byte[] ctx = bytes("ctx");
    byte[] sig = SlhDsa128s.sign(kp.secretKey(), msg, ctx);
    assertThat(SlhDsa128s.verify(kp.publicKey(), msg, sig, ctx)).isTrue();
    assertThat(SlhDsa128s.verify(kp.publicKey(), msg, sig, new byte[0])).isFalse();
    assertThat(SlhDsa128s.verify(kp.publicKey(), bytes("x"), sig, ctx)).isFalse();
    byte[] det = SlhDsa128s.signWith(kp.secretKey(), msg, ctx, true);
    assertThat(det).isEqualTo(SlhDsa128s.signWith(kp.secretKey(), msg, ctx, true));
    assertThat(SlhDsa128s.verify(kp.publicKey(), msg, det, ctx)).isTrue();
    assertThat(code(() -> SlhDsa128s.keygen(new byte[47]))).isEqualTo("BAD_KEY_LENGTH");
    assertThat(code(() -> SlhDsa128s.sign(new byte[3], msg, ctx))).isEqualTo("BAD_KEY_LENGTH");
    assertThat(code(() -> SlhDsa128s.sign(kp.secretKey(), msg, new byte[256])))
        .isEqualTo("INVALID_CONTEXT");
    assertThat(SlhDsa128s.verify(kp.publicKey(), msg, sig, new byte[256])).isFalse();
    assertThat(SlhDsa128s.verify(new byte[3], msg, sig, ctx)).isFalse();
    assertThat(kp.toString()).doesNotContain("[B@");
  }

  @Test
  void jwsHibridoIdaYVuelta() throws Exception {
    KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
    g.initialize(new java.security.spec.ECGenParameterSpec("secp256r1"));
    KeyPair ec = g.generateKeyPair();
    ECPublicKey pub = (ECPublicKey) ec.getPublic();
    final byte[] x = fixed32(pub.getW().getAffineX());
    final byte[] y = fixed32(pub.getW().getAffineY());
    final byte[] seed = MlDsa65.generateSeed();
    final byte[] pqPub = MlDsa65.keyPairFromSeed(seed).publicKey();
    HybridJws.EsSigner es = HybridJws.EsSigner.of("es-1", ec.getPrivate());
    HybridJws.PqSigner pq = HybridJws.PqSigner.of("pq-1", seed);
    HybridJws.KeyResolver keys =
        new HybridJws.KeyResolver() {
          @Override
          public HybridJws.VerifyKey resolve(String kid) {
            if ("es-1".equals(kid)) {
              return HybridJws.VerifyKey.es256(x, y);
            }
            return "pq-1".equals(kid) ? HybridJws.VerifyKey.mlDsa65(pqPub) : null;
          }
        };
    final byte[] payload = bytes("{\"sub\":\"u1\"}");
    String json = HybridJws.signJson(payload, "at+jwt", es, pq);
    String es256 = HybridJws.signCompact(JwsAlg.ES256, payload, "at+jwt", es, null);
    String mldsa = HybridJws.signCompact(JwsAlg.ML_DSA_65, payload, "at+jwt", null, pq);
    String pqs = HybridJws.signCompactPqs(payload, "at+jwt", es, pq);
    assertThat(HybridJws.verify(json, PqProfile.HYBRID, keys).algorithms())
        .containsExactly(JwsAlg.ES256, JwsAlg.ML_DSA_65);
    assertThat(HybridJws.verify(json, "hybrid", keys).payload()).isEqualTo(payload);
    assertThat(HybridJws.verify(es256, "classic", keys).algorithms()).containsExactly(JwsAlg.ES256);
    assertThat(HybridJws.verify(mldsa, "pq", keys).algorithms()).containsExactly(JwsAlg.ML_DSA_65);
    assertThat(HybridJws.verify(pqs, "hybrid", keys).algorithms())
        .containsExactly(JwsAlg.ES256, JwsAlg.ML_DSA_65);
    assertThat(code(() -> HybridJws.verify(es256, "hybrid", keys)))
        .isEqualTo("PQ_SIGNATURE_MISSING");
    assertThat(code(() -> HybridJws.verify(mldsa, "classic", keys)))
        .isEqualTo("CLASSIC_SIGNATURE_MISSING");
    assertThat(code(() -> HybridJws.verify(json, "turbo", keys))).isEqualTo("UNKNOWN_PROFILE");
    assertThat(code(() -> HybridJws.signCompact(JwsAlg.ES256, payload, "t", null, pq)))
        .isEqualTo("INVALID_ARGUMENT");
    assertThat(code(() -> HybridJws.signCompact(JwsAlg.ML_DSA_65, payload, "t", es, null)))
        .isEqualTo("INVALID_ARGUMENT");
    String[] bad = {
      "[]",
      "{",
      "{\"payload\":1,\"signatures\":[]}",
      "{\"payload\":\"AA\",\"signatures\":[1]}",
      "{\"payload\":\"AA\",\"signatures\":[{\"protected\":\"AA\"}]}",
      "a.b",
      "..",
    };
    for (final String t : bad) {
      assertThat(code(() -> HybridJws.verify(t, "classic", keys))).isEqualTo("BAD_JWS");
    }
    assertThat(es.toString()).contains("key=***");
    assertThat(pq.toString()).contains("seed=***");
  }
}
