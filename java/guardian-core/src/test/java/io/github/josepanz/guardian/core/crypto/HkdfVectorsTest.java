package io.github.josepanz.guardian.core.crypto;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.josepanz.guardian.core.codec.Hex;
import io.github.josepanz.guardian.core.vectors.Vectors;
import java.util.List;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.TestFactory;

/** Sanidad de la primitiva: HKDF-SHA256 contra los casos de RFC 5869 de {@code hkdf.json}. */
class HkdfVectorsTest {

  @TestFactory
  List<DynamicTest> hkdfConformeALosVectores() {
    return Vectors.tests(
        "hkdf.json",
        (op, in, exp) -> {
          byte[] prk =
              Hkdf.extract(
                  Hex.decode(in.get("salt_hex").asText()), Hex.decode(in.get("ikm_hex").asText()));
          switch (op) {
            case "hkdf":
              byte[] okm =
                  Hkdf.expand(
                      prk, Hex.decode(in.get("info_hex").asText()), in.get("length").asInt());
              assertThat(Hex.encode(prk)).isEqualTo(exp.get("prk_hex").asText());
              assertThat(Hex.encode(okm)).isEqualTo(exp.get("okm_hex").asText());
              break;
            case "hkdf-extract":
              assertThat(Hex.encode(prk)).isEqualTo(exp.get("prk_hex").asText());
              break;
            default:
              throw new AssertionError("operación sin implementar: " + op);
          }
        });
  }
}
