package io.github.josepanz.guardian.core.gkb;

import static org.assertj.core.api.Assertions.assertThat;

import com.fasterxml.jackson.databind.JsonNode;
import io.github.josepanz.guardian.core.codec.Hex;
import io.github.josepanz.guardian.core.gkd.Keyring;
import io.github.josepanz.guardian.core.gkd.Purpose;
import io.github.josepanz.guardian.core.vectors.Vectors;
import java.util.HashMap;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.TestFactory;

/**
 * GKB-1 contra {@code gkb1.json}: wrap byte a byte, unwrap, enforcement de uso, KCV y huella RFC
 * 7638.
 */
class Gkb1VectorsTest {

  static KeyHeader header(JsonNode h) {
    return KeyHeader.parse(
        h.get("alg").asText(),
        h.get("usage").asText(),
        h.get("mode").asText(),
        h.get("exportability").asText(),
        h.get("version").asLong(),
        h.get("kid").asText(),
        h.get("not_after").asText());
  }

  @TestFactory
  List<DynamicTest> gkb1ConformeALosVectores() {
    return Vectors.tests(
        "gkb1.json",
        (op, in, exp) -> {
          switch (op) {
            case "gkb1-wrap":
              Keyring kr = Vectors.keyring(in.get("root_hex").asText(), in.get("versions"));
              KeyHeader h = header(in.get("header"));
              String block =
                  Gkb1.wrap(
                      kr,
                      h,
                      Hex.decode(in.get("key_hex").asText()),
                      Hex.decode(in.get("iv_hex").asText()));
              assertThat(block).isEqualTo(exp.get("block").asText());
              assertThat(Hex.encode(h.encode())).isEqualTo(exp.get("header_hex").asText());
              assertThat(Hex.encode(kr.deriveForIssue(Purpose.KEK, h.version(), "ctx:gkb1")))
                  .isEqualTo(exp.get("kbpk_hex").asText());
              break;
            case "gkb1-unwrap":
              Keyring kr2 = Vectors.keyring(in.get("root_hex").asText(), in.get("versions"));
              UnwrappedKey key = Gkb1.unwrap(kr2, in.get("block").asText());
              KeyHeader want = header(exp.get("header"));
              assertThat(key.header().toString()).isEqualTo(want.toString());
              assertThat(Hex.encode(key.header().encode())).isEqualTo(Hex.encode(want.encode()));
              assertThat(Hex.encode(key.authorize(operationFor(key.header()), 1700000000L, false)))
                  .isEqualTo(exp.get("key_hex").asText());
              break;
            case "gkb1-check-use":
              Gkb1.checkUse(
                  header(in.get("header")),
                  in.get("operation").asText(),
                  in.get("now").asLong(),
                  in.get("destination_trusted").asBoolean());
              assertThat(exp.get("allowed").asBoolean()).isTrue();
              break;
            case "gkb1-kcv":
              assertThat(Gkb1.kcv(Hex.decode(in.get("key_hex").asText())))
                  .isEqualTo(exp.get("kcv").asText());
              break;
            case "gkb1-thumbprint":
              Map<String, Object> jwk = new HashMap<String, Object>();
              for (Iterator<Map.Entry<String, JsonNode>> it = in.get("jwk").fields();
                  it.hasNext(); ) {
                Map.Entry<String, JsonNode> e = it.next();
                jwk.put(e.getKey(), e.getValue().asText());
              }
              assertThat(Gkb1.thumbprint(jwk)).isEqualTo(exp.get("thumbprint").asText());
              assertThat(Gkb1.canonicalJwk(jwk)).isEqualTo(exp.get("canonical").asText());
              break;
            default:
              throw new AssertionError("operación sin implementar: " + op);
          }
        });
  }

  /** Una operación válida para el header, para poder leer el material a través del enforcement. */
  static KeyOperation operationFor(KeyHeader h) {
    switch (h.usage()) {
      case SIGN:
        return KeyOperation.SIGN;
      case VERIFY:
        return KeyOperation.VERIFY;
      case ENCRYPT:
        return KeyOperation.ENCRYPT;
      case DECRYPT:
        return KeyOperation.DECRYPT;
      case WRAP:
        return KeyOperation.WRAP;
      case UNWRAP:
        return KeyOperation.UNWRAP;
      case DERIVE:
        return KeyOperation.DERIVE;
      default:
        return h.mode() == KeyMode.GENERATE_ONLY
            ? KeyOperation.MAC_GENERATE
            : KeyOperation.MAC_VERIFY;
    }
  }
}
