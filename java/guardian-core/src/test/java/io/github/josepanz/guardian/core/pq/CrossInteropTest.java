package io.github.josepanz.guardian.core.pq;

import static org.assertj.core.api.Assertions.assertThat;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import io.github.josepanz.guardian.core.codec.B64u;
import io.github.josepanz.guardian.core.codec.Hex;
import io.github.josepanz.guardian.core.vectors.Vectors;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

/**
 * Interoperabilidad Node <-> Java con fixtures versionados en {@code spec/vectors/pq/cross/}.
 * {@code java.json} lo escribe este test con {@code GUARDIAN_WRITE_CROSS=1} y {@code node.json} lo
 * escribe el test de Node. Por defecto cada lado verifica y abre LOS DOS archivos: un token híbrido
 * y un sobre GHE-1 generados por Node se validan acá, y los de Java se validan en Node. Las claves
 * son efímeras y de prueba.
 */
class CrossInteropTest {

  private static final ObjectMapper MAPPER = new ObjectMapper();
  private static final byte[] PAYLOAD =
      "{\"iss\":\"https://auth.example.com\",\"sub\":\"user-1\",\"aud\":\"api\",\"exp\":1900000000}"
          .getBytes(StandardCharsets.UTF_8);
  private static final String TYP = "at+jwt";

  private static Path crossDir() {
    return Vectors.dir().resolve("pq").resolve("cross");
  }

  private static byte[] fixed32(java.math.BigInteger v) {
    byte[] raw = v.toByteArray();
    byte[] out = new byte[32];
    int n = Math.min(raw.length, 32);
    System.arraycopy(raw, raw.length - n, out, 32 - n, n);
    return out;
  }

  private static Map<String, Object> token(String form, String profile, String token) {
    Map<String, Object> m = new LinkedHashMap<String, Object>();
    m.put("form", form);
    m.put("profile", profile);
    m.put("token", token);
    return m;
  }

  private static Map<String, Object> generate() throws Exception {
    KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
    g.initialize(new ECGenParameterSpec("secp256r1"));
    KeyPair ec = g.generateKeyPair();
    ECPublicKey pub = (ECPublicKey) ec.getPublic();
    byte[] seed = MlDsa65.generateSeed();
    HybridJws.EsSigner es = HybridJws.EsSigner.of("es-1", ec.getPrivate());
    HybridJws.PqSigner pq = HybridJws.PqSigner.of("pq-1", seed);

    List<Object> tokens = new ArrayList<Object>();
    tokens.add(token("json", "hybrid", HybridJws.signJson(PAYLOAD, TYP, es, pq)));
    tokens.add(
        token(
            "compact-es256",
            "classic",
            HybridJws.signCompact(JwsAlg.ES256, PAYLOAD, TYP, es, null)));
    tokens.add(
        token(
            "compact-mldsa65",
            "pq",
            HybridJws.signCompact(JwsAlg.ML_DSA_65, PAYLOAD, TYP, null, pq)));
    tokens.add(token("compact-pqs", "hybrid", HybridJws.signCompactPqs(PAYLOAD, TYP, es, pq)));

    List<Object> ghe = new ArrayList<Object>();
    for (KemId kem : KemId.values()) {
      Ghe1.KeyPair kp = Ghe1.generateKeyPair(kem);
      byte[] plaintext =
          ("secreto generado por java para " + kem.wire()).getBytes(StandardCharsets.UTF_8);
      Map<String, Object> e = new LinkedHashMap<String, Object>();
      e.put("kem_id", kem.wire());
      e.put("context", "interop:java-to-node");
      e.put("plaintext_hex", Hex.encode(plaintext));
      e.put("private_key_hex", Hex.encode(kp.privateKey()));
      e.put("envelope", Ghe1.seal(kem, kp.publicKey(), "interop:java-to-node", plaintext));
      ghe.add(e);
    }

    Map<String, Object> esKey = new LinkedHashMap<String, Object>();
    esKey.put("kid", "es-1");
    esKey.put("x_hex", Hex.encode(fixed32(pub.getW().getAffineX())));
    esKey.put("y_hex", Hex.encode(fixed32(pub.getW().getAffineY())));
    Map<String, Object> pqKey = new LinkedHashMap<String, Object>();
    pqKey.put("kid", "pq-1");
    pqKey.put("public_hex", Hex.encode(MlDsa65.keyPairFromSeed(seed).publicKey()));
    Map<String, Object> keys = new LinkedHashMap<String, Object>();
    keys.put("es", esKey);
    keys.put("pq", pqKey);

    Map<String, Object> fx = new LinkedHashMap<String, Object>();
    fx.put("generator", "java");
    fx.put(
        "note",
        "fixtures de interoperabilidad con claves de prueba efímeras (spec/PQ-PROFILES §13)");
    fx.put("payload_b64u", B64u.encode(PAYLOAD));
    fx.put("keys", keys);
    fx.put("tokens", tokens);
    fx.put("ghe1", ghe);
    return fx;
  }

  private static int verifyFixture(JsonNode fx) {
    final JsonNode es = fx.get("keys").get("es");
    final JsonNode pq = fx.get("keys").get("pq");
    HybridJws.KeyResolver keys =
        new HybridJws.KeyResolver() {
          @Override
          public HybridJws.VerifyKey resolve(String kid) {
            if (kid.equals(es.get("kid").asText())) {
              return HybridJws.VerifyKey.es256(
                  Hex.decode(es.get("x_hex").asText()), Hex.decode(es.get("y_hex").asText()));
            }
            if (kid.equals(pq.get("kid").asText())) {
              return HybridJws.VerifyKey.mlDsa65(Hex.decode(pq.get("public_hex").asText()));
            }
            return null;
          }
        };
    int n = 0;
    for (JsonNode t : fx.get("tokens")) {
      HybridJws.Verified v =
          HybridJws.verify(t.get("token").asText(), t.get("profile").asText(), keys);
      assertThat(v.payloadB64()).isEqualTo(fx.get("payload_b64u").asText());
      if ("json".equals(t.get("form").asText())) {
        // un token híbrido válido exige las dos firmas
        assertThat(v.algorithms()).containsExactly(JwsAlg.ES256, JwsAlg.ML_DSA_65);
      }
      n++;
    }
    for (JsonNode g : fx.get("ghe1")) {
      byte[] pt =
          Ghe1.open(
              g.get("envelope").asText(),
              Hex.decode(g.get("private_key_hex").asText()),
              g.get("context").asText());
      assertThat(Hex.encode(pt)).isEqualTo(g.get("plaintext_hex").asText());
      n++;
    }
    return n;
  }

  private static JsonNode load(String name) throws IOException {
    Path p = crossDir().resolve(name);
    assertThat(Files.exists(p)).as("falta " + name).isTrue();
    return MAPPER.readTree(Files.readAllBytes(p));
  }

  @Test
  void escribeJavaJsonSiSePide() throws Exception {
    if (!"1".equals(System.getenv("GUARDIAN_WRITE_CROSS"))) {
      return;
    }
    Map<String, Object> fx = generate();
    JsonNode tree = MAPPER.valueToTree(fx);
    assertThat(verifyFixture(tree)).isEqualTo(6); // round trip propio antes de escribir
    Files.createDirectories(crossDir());
    byte[] out =
        (MAPPER.copy().enable(SerializationFeature.INDENT_OUTPUT).writeValueAsString(fx) + "\n")
            .getBytes(StandardCharsets.UTF_8);
    Files.write(crossDir().resolve("java.json"), out);
  }

  @Test
  void verificaYAbreLosFixturesDeNodeYDeJava() throws Exception {
    for (String name : new String[] {"node.json", "java.json"}) {
      JsonNode fx = load(name);
      assertThat(fx.get("generator").asText()).isEqualTo(name.replace(".json", ""));
      assertThat(verifyFixture(fx)).as(name).isEqualTo(6); // 4 tokens + 2 sobres
    }
  }
}
