package io.github.josepanz.guardian.core.gkd;

import static org.assertj.core.api.Assertions.assertThat;

import com.fasterxml.jackson.databind.JsonNode;
import io.github.josepanz.guardian.core.codec.Hex;
import io.github.josepanz.guardian.core.vectors.Vectors;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.TestFactory;

/**
 * GKD-1 contra {@code gkd1.json}: PRK, derivación por propósito, hijos, delegación y política de
 * versiones.
 */
class Gkd1VectorsTest {

  static List<String> segments(JsonNode arr) {
    List<String> out = new ArrayList<String>();
    for (JsonNode s : arr) {
      out.add(s.asText());
    }
    return out;
  }

  @TestFactory
  List<DynamicTest> gkd1ConformeALosVectores() {
    return Vectors.tests(
        "gkd1.json",
        (op, in, exp) -> {
          switch (op) {
            case "gkd1-prk":
              assertThat(Hex.encode(Gkd1.prk(Hex.decode(in.get("root_hex").asText()))))
                  .isEqualTo(exp.get("prk_hex").asText());
              break;
            case "gkd1-derive":
              byte[] key =
                  Gkd1.derive(
                      Hex.decode(in.get("root_hex").asText()),
                      Purpose.parse(in.get("purpose").asText()),
                      in.get("version").asLong(),
                      segments(in.get("segments")));
              assertThat(Hex.encode(key)).isEqualTo(exp.get("key_hex").asText());
              if (exp.has("k_hex") && in.get("segments").size() == 0) {
                assertThat(Hex.encode(key)).isEqualTo(exp.get("k_hex").asText());
              }
              break;
            case "gkd1-all-purposes":
              for (Iterator<Map.Entry<String, JsonNode>> it = exp.get("keys_hex").fields();
                  it.hasNext(); ) {
                Map.Entry<String, JsonNode> e = it.next();
                byte[] k =
                    Gkd1.derive(
                        Hex.decode(in.get("root_hex").asText()),
                        Purpose.parse(e.getKey()),
                        in.get("version").asLong(),
                        new ArrayList<String>());
                assertThat(Hex.encode(k)).as(e.getKey()).isEqualTo(e.getValue().asText());
              }
              assertThat(Purpose.values()).hasSize(exp.get("keys_hex").size());
              break;
            case "gkd1-child":
              byte[] k = Hex.decode(in.get("key_hex").asText());
              for (String seg : segments(in.get("segments"))) {
                k = Gkd1.child(k, seg);
              }
              assertThat(Hex.encode(k)).isEqualTo(exp.get("key_hex").asText());
              break;
            case "gkd1-version-policy":
              VersionState st = VersionState.parse(in.get("state").asText());
              if ("issue".equals(in.get("operation").asText())) {
                st.requireIssue();
              } else {
                st.requireValidate();
              }
              assertThat(exp.get("allowed").asBoolean()).isTrue();
              break;
            default:
              throw new AssertionError("operación sin implementar: " + op);
          }
        });
  }
}
