package io.github.josepanz.guardian.core.gee;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.josepanz.guardian.core.codec.Hex;
import io.github.josepanz.guardian.core.codec.Lp;
import io.github.josepanz.guardian.core.gkd.Keyring;
import io.github.josepanz.guardian.core.gkd.Purpose;
import io.github.josepanz.guardian.core.vectors.Vectors;
import java.util.List;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.TestFactory;

/**
 * GEE-1 contra {@code gee1.json}: cifrado con IV fijo (solo vectores), KEK, AAD y descifrado con
 * rechazos.
 */
class Gee1VectorsTest {

  @TestFactory
  List<DynamicTest> gee1ConformeALosVectores() {
    return Vectors.tests(
        "gee1.json",
        (op, in, exp) -> {
          Keyring kr = Vectors.keyring(in.get("root_hex").asText(), in.get("versions"));
          switch (op) {
            case "gee1-encrypt":
              long v = in.get("version").asLong();
              String ctx = in.get("context").asText();
              String rec = in.get("record_id").asText();
              String blob =
                  Gee1.encrypt(
                      kr,
                      v,
                      ctx,
                      rec,
                      Hex.decode(in.get("plaintext_hex").asText()),
                      Hex.decode(in.get("iv_hex").asText()));
              assertThat(blob).isEqualTo(exp.get("blob").asText());
              byte[] kek = kr.deriveForIssue(Purpose.KEK, v, "ctx:" + ctx);
              assertThat(Hex.encode(kek)).isEqualTo(exp.get("kek_hex").asText());
              byte[] aad = Lp.builder().raw("gee1").lp(Long.toString(v)).lp(ctx).lp(rec).build();
              assertThat(Hex.encode(aad)).isEqualTo(exp.get("aad_hex").asText());
              break;
            case "gee1-decrypt":
              byte[] pt =
                  Gee1.decrypt(
                      kr,
                      in.get("blob").asText(),
                      in.get("context").asText(),
                      in.get("record_id").asText());
              assertThat(Hex.encode(pt)).isEqualTo(exp.get("plaintext_hex").asText());
              break;
            default:
              throw new AssertionError("operación sin implementar: " + op);
          }
        });
  }

  @org.junit.jupiter.api.Test
  void cadaCifradoUsaUnIvNuevo() {
    Keyring kr =
        Vectors.keyring(
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
            1,
            io.github.josepanz.guardian.core.gkd.VersionState.ACTIVE);
    String a = Gee1.encrypt(kr, 1, "t.c", "r1", new byte[] {1, 2, 3});
    String b = Gee1.encrypt(kr, 1, "t.c", "r1", new byte[] {1, 2, 3});
    assertThat(a).isNotEqualTo(b);
    assertThat(Gee1.decrypt(kr, a, "t.c", "r1")).containsExactly(1, 2, 3);
  }
}
