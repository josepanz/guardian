package io.github.josepanz.guardian.core.sss;

import static org.assertj.core.api.Assertions.assertThat;

import com.fasterxml.jackson.databind.JsonNode;
import io.github.josepanz.guardian.core.codec.Hex;
import io.github.josepanz.guardian.core.gkb.Gkb1;
import io.github.josepanz.guardian.core.vectors.Vectors;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.TestFactory;

/**
 * SSS-1 contra {@code sss1.json}: GF(256), reparto Shamir, recombinación, parseo y componentes XOR.
 */
class Sss1VectorsTest {

  static List<String> strings(JsonNode arr) {
    List<String> out = new ArrayList<String>();
    for (JsonNode s : arr) {
      out.add(s.asText());
    }
    return out;
  }

  @TestFactory
  List<DynamicTest> sss1ConformeALosVectores() {
    return Vectors.tests(
        "sss1.json",
        (op, in, exp) -> {
          switch (op) {
            case "gf-mul":
              assertThat(Gf256.mul(in.get("a").asInt(), in.get("b").asInt()))
                  .isEqualTo(exp.get("product").asInt());
              break;
            case "gf-inv":
              assertThat(Gf256.inv(in.get("a").asInt())).isEqualTo(exp.get("inverse").asInt());
              break;
            case "sss1-split":
              List<Share> shares =
                  Sss1.split(
                      Hex.decode(in.get("secret_hex").asText()),
                      in.get("k").asInt(),
                      in.get("n").asInt(),
                      Hex.decode(in.get("set_id_hex").asText()),
                      Hex.decode(in.get("coefficients_hex").asText()));
              assertThat(Hex.encode(shares.get(0).checksum()))
                  .isEqualTo(exp.get("checksum_hex").asText());
              for (JsonNode want : exp.get("shares")) {
                Share s = shares.get(want.get("index").asInt() - 1);
                assertThat(s.encode()).isEqualTo(want.get("share").asText());
              }
              break;
            case "sss1-combine":
              byte[] secret = Sss1.combine(strings(in.get("shares")));
              assertThat(Hex.encode(secret)).isEqualTo(exp.get("secret_hex").asText());
              assertThat(Gkb1.kcv(secret)).isEqualTo(exp.get("kcv").asText());
              break;
            case "sss1-parse":
              Share p = Share.parse(in.get("share").asText());
              assertThat(Hex.encode(p.setId())).isEqualTo(exp.get("set_id_hex").asText());
              assertThat(p.threshold()).isEqualTo(exp.get("k").asInt());
              assertThat(p.total()).isEqualTo(exp.get("n").asInt());
              assertThat(p.index()).isEqualTo(exp.get("index").asInt());
              assertThat(Hex.encode(p.checksum())).isEqualTo(exp.get("checksum_hex").asText());
              assertThat(Hex.encode(p.y())).isEqualTo(exp.get("y_hex").asText());
              break;
            case "xor-split":
              List<byte[]> random = new ArrayList<byte[]>();
              for (JsonNode r : in.get("random_components_hex")) {
                random.add(Hex.decode(r.asText()));
              }
              byte[] root = Hex.decode(in.get("root_hex").asText());
              List<Xor1.Component> comps = Xor1.split(root, in.get("n").asInt(), random);
              assertThat(comps).hasSize(exp.get("components").size());
              for (JsonNode want : exp.get("components")) {
                Xor1.Component c = comps.get(want.get("index").asInt() - 1);
                assertThat(c.encoded()).isEqualTo(want.get("component").asText());
                assertThat(c.kcv()).isEqualTo(want.get("kcv").asText());
              }
              assertThat(Gkb1.kcv(root)).isEqualTo(exp.get("root_kcv").asText());
              break;
            case "xor-combine":
              byte[] r =
                  Xor1.combine(
                      strings(in.get("components")), Vectors.textOrNull(in.get("expected_kcv")));
              assertThat(Hex.encode(r)).isEqualTo(exp.get("root_hex").asText());
              assertThat(Gkb1.kcv(r)).isEqualTo(exp.get("root_kcv").asText());
              break;
            default:
              throw new AssertionError("operación sin implementar: " + op);
          }
        });
  }
}
