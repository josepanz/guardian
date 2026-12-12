package io.github.josepanz.guardian.core.pq;

import static org.assertj.core.api.Assertions.assertThat;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.github.josepanz.guardian.core.codec.B64u;
import io.github.josepanz.guardian.core.codec.Hex;
import io.github.josepanz.guardian.core.vectors.Vectors;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.TestFactory;

/**
 * Conformidad contra {@code spec/vectors/pq}: KAT de NIST (ML-KEM, ML-DSA, SLH-DSA), X-Wing del
 * draft-11, GHE-1 y JWS híbrido/AKP. Solo se comparan bytes de firmas ML-DSA con la variante
 * determinista; el resto verifica firmas dadas.
 */
class PqVectorsTest {

  private static final ObjectMapper MAPPER = new ObjectMapper();

  private static byte[] hex(JsonNode n, String field) {
    return Hex.decode(n.get(field).asText());
  }

  private static JsonNode tree(Object o) {
    return MAPPER.valueToTree(o);
  }

  private static String h(byte[] b) {
    return Hex.encode(b);
  }

  @TestFactory
  List<DynamicTest> mlKem() {
    return Vectors.tests(
        "pq/mlkem.json",
        (op, in, exp) -> {
          String param = in.get("param").asText();
          switch (op) {
            case "mlkem-keygen":
              MlKem.KeyPair kp = MlKem.keygen(param, hex(in, "seed_hex"));
              assertThat(h(kp.encapsulationKey())).isEqualTo(exp.get("ek_hex").asText());
              assertThat(h(kp.decapsulationKey())).isEqualTo(exp.get("dk_hex").asText());
              break;
            case "mlkem-encaps":
              MlKem.Encapsulation e =
                  MlKem.encapsDerand(param, hex(in, "ek_hex"), hex(in, "m_hex"));
              assertThat(h(e.ciphertext())).isEqualTo(exp.get("c_hex").asText());
              assertThat(h(e.sharedSecret())).isEqualTo(exp.get("k_hex").asText());
              break;
            case "mlkem-decaps":
              assertThat(h(MlKem.decaps(param, hex(in, "dk_hex"), hex(in, "c_hex"))))
                  .isEqualTo(exp.get("k_hex").asText());
              break;
            default:
              throw new AssertionError("operación sin implementar: " + op);
          }
        });
  }

  @TestFactory
  List<DynamicTest> mlDsa65() {
    return Vectors.tests(
        "pq/mldsa65.json",
        (op, in, exp) -> {
          assertThat(in.get("param").asText()).isEqualTo("ML-DSA-65");
          switch (op) {
            case "mldsa-keygen":
              MlDsa65.KeyPair kp = MlDsa65.keyPairFromSeed(hex(in, "seed_hex"));
              assertThat(h(kp.publicKey())).isEqualTo(exp.get("pk_hex").asText());
              assertThat(h(kp.secretKey())).isEqualTo(exp.get("sk_hex").asText());
              break;
            case "mldsa-sign-det":
              // única comparación de bytes de una firma ML-DSA: la variante determinista
              assertThat(
                      h(
                          MlDsa65.signWithSecretKey(
                              hex(in, "sk_hex"),
                              hex(in, "message_hex"),
                              hex(in, "context_hex"),
                              true)))
                  .isEqualTo(exp.get("signature_hex").asText());
              break;
            case "mldsa-verify":
              assertThat(
                      MlDsa65.verify(
                          hex(in, "pk_hex"),
                          hex(in, "message_hex"),
                          hex(in, "signature_hex"),
                          hex(in, "context_hex")))
                  .isEqualTo(exp.get("valid").asBoolean());
              break;
            default:
              throw new AssertionError("operación sin implementar: " + op);
          }
        });
  }

  @TestFactory
  List<DynamicTest> slhDsa() {
    return Vectors.tests(
        "pq/slhdsa.json",
        (op, in, exp) -> {
          switch (op) {
            case "slhdsa-keygen":
              SlhDsa128s.KeyPair kp = SlhDsa128s.keygen(hex(in, "seed_hex"));
              assertThat(h(kp.publicKey())).isEqualTo(exp.get("pk_hex").asText());
              assertThat(h(kp.secretKey())).isEqualTo(exp.get("sk_hex").asText());
              break;
            case "slhdsa-verify":
              assertThat(
                      SlhDsa128s.verify(
                          hex(in, "pk_hex"),
                          hex(in, "message_hex"),
                          hex(in, "signature_hex"),
                          hex(in, "context_hex")))
                  .isEqualTo(exp.get("valid").asBoolean());
              break;
            default:
              throw new AssertionError("operación sin implementar: " + op);
          }
        });
  }

  @TestFactory
  List<DynamicTest> xwing() {
    return Vectors.tests(
        "pq/xwing.json",
        (op, in, exp) -> {
          switch (op) {
            case "xwing-keygen":
              assertThat(h(XWing.publicKey(hex(in, "seed_hex"))))
                  .isEqualTo(exp.get("pk_hex").asText());
              break;
            case "xwing-encaps":
              XWing.Encapsulation e =
                  XWing.encapsulateDerand(hex(in, "pk_hex"), hex(in, "eseed_hex"));
              assertThat(h(e.ciphertext())).isEqualTo(exp.get("ct_hex").asText());
              assertThat(h(e.sharedSecret())).isEqualTo(exp.get("ss_hex").asText());
              break;
            case "xwing-decaps":
              assertThat(h(XWing.decapsulate(hex(in, "ct_hex"), hex(in, "seed_hex"))))
                  .isEqualTo(exp.get("ss_hex").asText());
              break;
            default:
              throw new AssertionError("operación sin implementar: " + op);
          }
        });
  }

  @TestFactory
  List<DynamicTest> ghe1() {
    return Vectors.tests(
        "pq/ghe1.json",
        (op, in, exp) -> {
          switch (op) {
            case "ghe1-seal":
              String kemId = in.get("kem_id").asText();
              byte[] pk = Ghe1.publicKey(KemId.parse(kemId), hex(in, "seed_hex"));
              Ghe1.Sealed s =
                  Ghe1.sealWithRandomness(
                      kemId,
                      pk,
                      in.get("context").asText(),
                      hex(in, "plaintext_hex"),
                      null,
                      null,
                      hex(in, "eseed_hex"),
                      hex(in, "iv_hex"));
              assertThat(h(pk)).isEqualTo(exp.get("public_key_hex").asText());
              assertThat(s.sharedSecretHex).isEqualTo(exp.get("shared_secret_hex").asText());
              assertThat(s.keyHex).isEqualTo(exp.get("key_hex").asText());
              assertThat(s.aadHex).isEqualTo(exp.get("aad_hex").asText());
              assertThat(s.envelope).isEqualTo(exp.get("envelope").asText());
              break;
            case "ghe1-open":
              List<String> allowed = null;
              if (in.has("allowed_kem_ids")) {
                allowed = new ArrayList<String>();
                for (JsonNode a : in.get("allowed_kem_ids")) {
                  allowed.add(a.asText());
                }
              }
              byte[] pt =
                  Ghe1.open(
                      in.get("envelope").asText(),
                      hex(in, "seed_hex"),
                      in.get("context").asText(),
                      null,
                      allowed);
              assertThat(h(pt)).isEqualTo(exp.get("plaintext_hex").asText());
              break;
            default:
              throw new AssertionError("operación sin implementar: " + op);
          }
        });
  }

  @SuppressWarnings("unchecked")
  private static HybridJws.KeyResolver resolver(final JsonNode keys) {
    return new HybridJws.KeyResolver() {
      @Override
      public HybridJws.VerifyKey resolve(String kid) {
        JsonNode k = keys.get(kid);
        if (k == null) {
          return null;
        }
        return "ES256".equals(k.get("alg").asText())
            ? HybridJws.VerifyKey.es256(hex(k, "x_hex"), hex(k, "y_hex"))
            : HybridJws.VerifyKey.mlDsa65(hex(k, "public_hex"));
      }
    };
  }

  @TestFactory
  @SuppressWarnings("unchecked")
  List<DynamicTest> jwsAndAkp() {
    return Vectors.tests(
        "pq/jws.json",
        (op, in, exp) -> {
          switch (op) {
            case "akp-jwk":
              byte[] seed = hex(in, "seed_hex");
              String kid = in.get("kid").asText();
              assertThat(tree(Akp.publicJwk(seed, kid))).isEqualTo(exp.get("public_jwk"));
              Map<String, Object> priv = Akp.privateJwk(seed, kid);
              assertThat(tree(priv)).isEqualTo(exp.get("private_jwk"));
              assertThat(Akp.thumbprint((String) priv.get("alg"), (String) priv.get("pub")))
                  .isEqualTo(exp.get("thumbprint").asText());
              break;
            case "akp-import":
              Akp.Imported imp = Akp.importJwk(MAPPER.convertValue(in.get("jwk"), Map.class));
              assertThat(h(imp.publicKey())).isEqualTo(exp.get("public_hex").asText());
              assertThat(imp.thumbprint()).isEqualTo(exp.get("thumbprint").asText());
              break;
            case "jws-verify":
              HybridJws.Verified v =
                  HybridJws.verify(
                      in.get("token").asText(),
                      in.get("policy").asText(),
                      resolver(in.get("keys")));
              List<String> algs = new ArrayList<String>();
              for (JwsAlg a : v.algorithms()) {
                algs.add(a.wire());
              }
              assertThat(exp.get("valid").asBoolean()).isTrue();
              assertThat(tree(algs)).isEqualTo(exp.get("algorithms"));
              assertThat(v.payloadB64()).isEqualTo(exp.get("payload_b64u").asText());
              assertThat(B64u.encode(v.payload())).isEqualTo(v.payloadB64());
              break;
            default:
              throw new AssertionError("operación sin implementar: " + op);
          }
        });
  }
}
