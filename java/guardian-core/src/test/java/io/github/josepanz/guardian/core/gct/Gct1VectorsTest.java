package io.github.josepanz.guardian.core.gct;

import static org.assertj.core.api.Assertions.assertThat;

import com.fasterxml.jackson.databind.JsonNode;
import io.github.josepanz.guardian.core.codec.Hex;
import io.github.josepanz.guardian.core.gkd.Keyring;
import io.github.josepanz.guardian.core.gkd.Purpose;
import io.github.josepanz.guardian.core.gkd.VersionState;
import io.github.josepanz.guardian.core.vectors.Vectors;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.TestFactory;

/**
 * GCT-1 contra {@code gct1.json}: ipH, emisión byte a byte, verificación en orden y canje único.
 */
class Gct1VectorsTest {

  /** Objeto del vector como mapa que conserva el orden de las claves. */
  static Map<String, Object> ordered(JsonNode p) {
    Map<String, Object> m = new LinkedHashMap<String, Object>();
    for (Iterator<Map.Entry<String, JsonNode>> it = p.fields(); it.hasNext(); ) {
      Map.Entry<String, JsonNode> e = it.next();
      m.put(
          e.getKey(),
          e.getValue().isNumber()
              ? (Object) Long.valueOf(e.getValue().asLong())
              : e.getValue().asText());
    }
    return m;
  }

  static CaptchaPayload payload(JsonNode p) {
    return new CaptchaPayload(
        p.get("v").asLong(),
        p.get("sid").asText(),
        p.get("cid").asText(),
        p.get("kind").asText(),
        p.get("lvl").asLong(),
        p.get("act").asText(),
        p.get("host").asText(),
        p.get("ipH").asText(),
        p.get("iat").asLong(),
        p.get("exp").asLong());
  }

  @TestFactory
  List<DynamicTest> gct1ConformeALosVectores() {
    return Vectors.tests(
        "gct1.json",
        (op, in, exp) -> {
          switch (op) {
            case "gct1-ip-hash":
              long v1 = in.get("version").asLong();
              Keyring k1 = Vectors.keyring(in.get("root_hex").asText(), v1, VersionState.ACTIVE);
              assertThat(Gct1.ipHash(k1, v1, in.get("ip").asText(), in.get("date").asText()))
                  .isEqualTo(exp.get("ipH").asText());
              break;
            case "gct1-issue":
              CaptchaPayload p = CaptchaPayload.fromMap(ordered(in.get("payload")), true);
              Keyring k2 =
                  Vectors.keyring(in.get("root_hex").asText(), p.version(), VersionState.ACTIVE);
              assertThat(p.toJson()).isEqualTo(exp.get("payload_json").asText());
              assertThat(Gct1.issue(k2, p)).isEqualTo(exp.get("token").asText());
              assertThat(
                      Hex.encode(
                          k2.deriveForIssue(Purpose.CAPTCHA, p.version(), "site:" + p.siteId())))
                  .isEqualTo(exp.get("key_hex").asText());
              break;
            case "gct1-verify":
              Keyring k3 = Vectors.keyring(in.get("root_hex").asText(), in.get("versions"));
              CaptchaPayload v =
                  Gct1.verify(
                      k3,
                      in.get("token").asText(),
                      in.get("expected_site").asText(),
                      Vectors.textOrNull(in.get("expected_host")),
                      Vectors.textOrNull(in.get("ip")),
                      in.get("now").asLong());
              assertThat(v.toJson()).isEqualTo(payload(exp.get("payload")).toJson());
              break;
            case "gct1-redeem-sequence":
              MemoryRedemptionStore store = new MemoryRedemptionStore();
              JsonNode results = exp.get("results");
              for (int i = 0; i < in.get("cids").size(); i++) {
                boolean fresh = store.redeem(in.get("cids").get(i).asText(), 0);
                if (results.get(i).has("accepted")) {
                  assertThat(fresh).as("cid " + i).isTrue();
                } else {
                  assertThat(fresh).as("cid " + i).isFalse();
                  assertThat(results.get(i).get("error").asText()).isEqualTo("REPLAYED_CID");
                }
              }
              break;
            default:
              throw new AssertionError("operación sin implementar: " + op);
          }
        });
  }
}
