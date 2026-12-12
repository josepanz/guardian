package io.github.josepanz.guardian.core.grs;

import static org.assertj.core.api.Assertions.assertThat;

import com.fasterxml.jackson.databind.JsonNode;
import io.github.josepanz.guardian.core.codec.B64u;
import io.github.josepanz.guardian.core.codec.Hex;
import io.github.josepanz.guardian.core.vectors.Vectors;
import java.util.HashMap;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.TestFactory;

/**
 * {@code GRS1-MLDSA65} contra {@code pq/grs1-mldsa65.json}: la firma se compara byte a byte solo
 * con la variante determinista de ML-DSA; la verificación usa firmas dadas.
 */
class Grs1MlDsaVectorsTest {

  private static Map<String, Grs1Key> keys(JsonNode node) {
    Map<String, Grs1Key> out = new HashMap<String, Grs1Key>();
    for (Iterator<Map.Entry<String, JsonNode>> it = node.fields(); it.hasNext(); ) {
      Map.Entry<String, JsonNode> e = it.next();
      JsonNode k = e.getValue();
      String alg = k.get("alg").asText();
      if ("mldsa65".equals(alg)) {
        out.put(e.getKey(), Grs1Key.mldsa65Public(Hex.decode(k.get("public_hex").asText())));
      } else if ("hmac".equals(alg)) {
        out.put(e.getKey(), Grs1Key.hmac(Hex.decode(k.get("key_hex").asText())));
      } else {
        throw new AssertionError("alg desconocido en el vector: " + alg);
      }
    }
    return out;
  }

  @TestFactory
  List<DynamicTest> grs1MlDsaConformeALosVectores() {
    return Vectors.tests(
        "pq/grs1-mldsa65.json",
        (op, in, exp) -> {
          switch (op) {
            case "grs1-sign":
              Grs1Key key =
                  Grs1Key.mldsa65SeedDeterministic(
                      Hex.decode(in.get("key").get("seed_hex").asText()));
              assertThat(key.scheme().wire()).isEqualTo(in.get("scheme").asText());
              Grs1.Signed s =
                  Grs1.sign(
                      key,
                      in.get("kid").asText(),
                      in.get("ts").asText(),
                      Hex.decode(in.get("nonce_hex").asText()),
                      Grs1VectorsTest.request(in.get("request")),
                      Grs1VectorsTest.strings(in.get("signed_headers")));
              assertThat(s.nonce()).isEqualTo(exp.get("nonce").asText());
              assertThat(s.canonical()).isEqualTo(exp.get("canonical").asText());
              assertThat(B64u.encode(s.signature())).isEqualTo(exp.get("signature").asText());
              assertThat(s.authorization()).isEqualTo(exp.get("authorization").asText());
              break;
            case "grs1-verify":
              Grs1Verifier verifier =
                  new Grs1Verifier(
                      keys(in.get("keys")), in.get("skew").asLong(), new MemoryNonceStore());
              Grs1Verifier.Result r =
                  verifier.verify(
                      Grs1VectorsTest.request(in.get("request")),
                      in.get("authorization").asText(),
                      in.get("now").asLong());
              assertThat(exp.get("valid").asBoolean()).isTrue();
              assertThat(r.kid()).isEqualTo(exp.get("kid").asText());
              assertThat(r.nonce()).isEqualTo(exp.get("nonce").asText());
              break;
            default:
              throw new AssertionError("operación sin implementar: " + op);
          }
        });
  }

  @org.junit.jupiter.api.Test
  void firmaAleatoriaVerificaYNoSeCompara() {
    byte[] seed = io.github.josepanz.guardian.core.pq.MlDsa65.generateSeed();
    Grs1Key key = Grs1Key.mldsa65Seed(seed);
    byte[] a = key.sign("m".getBytes());
    byte[] b = key.sign("m".getBytes());
    assertThat(a).isNotEqualTo(b);
    assertThat(key.verify("m".getBytes(), a)).isTrue();
    assertThat(key.verify("n".getBytes(), a)).isFalse();
    assertThat(key.toString()).doesNotContain(Hex.encode(seed));
  }
}
