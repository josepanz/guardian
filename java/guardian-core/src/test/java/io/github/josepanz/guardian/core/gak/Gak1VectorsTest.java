package io.github.josepanz.guardian.core.gak;

import static org.assertj.core.api.Assertions.assertThat;

import com.fasterxml.jackson.databind.JsonNode;
import io.github.josepanz.guardian.core.codec.Hex;
import io.github.josepanz.guardian.core.gkd.Keyring;
import io.github.josepanz.guardian.core.gkd.Purpose;
import io.github.josepanz.guardian.core.gkd.VersionState;
import io.github.josepanz.guardian.core.vectors.Vectors;
import java.util.List;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.TestFactory;

/** GAK-1 contra {@code gak1.json}: generación, parseo, modo importado y validación en capas. */
class Gak1VectorsTest {

  @TestFactory
  List<DynamicTest> gak1ConformeALosVectores() {
    return Vectors.tests(
        "gak1.json",
        (op, in, exp) -> {
          switch (op) {
            case "gak1-generate":
              generate(in, exp);
              break;
            case "gak1-parse":
              ParsedApiKey p =
                  Gak1.parse(
                      in.get("key").asText().toCharArray(), Vectors.textOrNull(in.get("prefix")));
              assertThat(p.prefix()).isEqualTo(exp.get("prefix").asText());
              assertThat(p.env()).isEqualTo(exp.get("env").asText());
              assertThat(p.kid()).isEqualTo(exp.get("kid").asText());
              assertThat(new String(p.secret())).isEqualTo(exp.get("secret").asText());
              assertThat(p.check()).isEqualTo(exp.get("check").asText());
              break;
            case "gak1-lookup":
              Keyring kr =
                  Vectors.keyring(
                      in.get("root_hex").asText(), in.get("version").asLong(), VersionState.ACTIVE);
              byte[] lookup =
                  Gak1.importedLookup(
                      kr, in.get("version").asLong(), in.get("credential").asText().toCharArray());
              assertThat(Hex.encode(lookup)).isEqualTo(exp.get("lookup_hex").asText());
              assertThat(
                      Hex.encode(
                          kr.deriveForIssue(Purpose.APIKEY_LOOKUP, in.get("version").asLong())))
                  .isEqualTo(exp.get("sk_hex").asText());
              assertThat(
                      Gak1.verifyImported(
                          kr,
                          in.get("version").asLong(),
                          in.get("credential").asText().toCharArray(),
                          lookup))
                  .isTrue();
              break;
            case "gak1-validate":
              validate(in, exp);
              break;
            default:
              throw new AssertionError("operación sin implementar: " + op);
          }
        });
  }

  private static void generate(JsonNode in, JsonNode exp) {
    long v = in.get("version").asLong();
    Keyring kr = Vectors.keyring(in.get("root_hex").asText(), v, VersionState.ACTIVE);
    GeneratedApiKey key =
        Gak1.generate(
            kr,
            in.get("prefix").asText(),
            in.get("env").asText(),
            v,
            in.get("tenant").asText(),
            in.get("client").asText(),
            in.get("generation").asLong(),
            Hex.decode(in.get("kid_hex").asText()));
    assertThat(new String(key.key())).isEqualTo(exp.get("key").asText());
    assertThat(key.kid()).isEqualTo(exp.get("kid").asText());
    ParsedApiKey parsed = Gak1.parse(key.key(), null);
    assertThat(new String(parsed.secret())).isEqualTo(exp.get("secret").asText());
    assertThat(parsed.check()).isEqualTo(exp.get("crc").asText());
    byte[] sk =
        kr.deriveForIssue(
            Purpose.APIKEY,
            v,
            "tenant:" + in.get("tenant").asText(),
            "client:" + in.get("client").asText(),
            "gen:" + in.get("generation").asLong());
    assertThat(Hex.encode(sk)).isEqualTo(exp.get("sk_hex").asText());
  }

  private static void validate(JsonNode in, JsonNode exp) {
    JsonNode r = in.get("record");
    final ApiKeyRecord rec =
        new ApiKeyRecord(
            r.get("kid").asText(),
            r.get("env").asText(),
            r.get("version").asLong(),
            r.get("tenant").asText(),
            r.get("client").asText(),
            r.get("generation").asLong(),
            r.get("status").asText(),
            Vectors.longOrNull(r.get("expires_at")),
            Vectors.longOrNull(r.get("grace_until")));
    Keyring kr =
        Vectors.keyring(
            in.get("root_hex").asText(),
            rec.masterKeyVersion(),
            VersionState.parse(r.get("master_key_state").asText()));
    ApiKeyValidator validator =
        new ApiKeyValidator(
            kr,
            in.get("prefix").asText(),
            null,
            new ApiKeyValidator.Registry() {
              @Override
              public ApiKeyRecord find(String kid) {
                return rec.kid().equals(kid) ? rec : null;
              }
            });
    ApiKeyValidator.ApiKeyValidation result =
        validator.validate(in.get("key").asText().toCharArray(), in.get("now").asLong());
    assertThat(exp.get("valid").asBoolean()).isTrue();
    assertThat(result.generation()).isEqualTo(exp.get("generation").asLong());
  }
}
