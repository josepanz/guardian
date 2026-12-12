package io.github.josepanz.guardian.core.otp;

import static org.assertj.core.api.Assertions.assertThat;

import com.fasterxml.jackson.databind.JsonNode;
import io.github.josepanz.guardian.core.codec.Hex;
import io.github.josepanz.guardian.core.gkd.Keyring;
import io.github.josepanz.guardian.core.gkd.VersionState;
import io.github.josepanz.guardian.core.vectors.Vectors;
import java.util.Base64;
import java.util.List;
import java.util.function.LongSupplier;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.TestFactory;

/**
 * OTP contra {@code otp.json}: HOTP/TOTP (RFC 4226/6238), OTP de email/SMS y códigos de
 * recuperación.
 */
class OtpVectorsTest {

  @TestFactory
  List<DynamicTest> otpConformeALosVectores() {
    return Vectors.tests(
        "otp.json",
        (op, in, exp) -> {
          switch (op) {
            case "hotp":
              assertThat(
                      Hotp.generate(
                          HmacAlgorithm.parse(in.get("algorithm").asText()),
                          Hex.decode(in.get("secret_hex").asText()),
                          in.get("counter").asLong(),
                          in.get("digits").asInt()))
                  .isEqualTo(exp.get("code").asText());
              break;
            case "totp":
              HmacAlgorithm alg = HmacAlgorithm.parse(in.get("algorithm").asText());
              byte[] secret = Hex.decode(in.get("secret_hex").asText());
              assertThat(
                      Totp.generate(
                          alg,
                          secret,
                          in.get("time").asLong(),
                          in.get("period").asInt(),
                          in.get("digits").asInt()))
                  .isEqualTo(exp.get("code").asText());
              assertThat(Totp.step(in.get("time").asLong(), in.get("period").asInt()))
                  .isEqualTo(exp.get("step").asLong());
              break;
            case "totp-validate":
              long step =
                  Totp.validate(
                      HmacAlgorithm.parse(in.get("algorithm").asText()),
                      Hex.decode(in.get("secret_hex").asText()),
                      in.get("digits").asInt(),
                      in.get("period").asInt(),
                      in.get("window").asInt(),
                      in.get("code").asText(),
                      in.get("now").asLong(),
                      Vectors.longOrNull(in.get("last_used_step")));
              assertThat(exp.get("valid").asBoolean()).isTrue();
              assertThat(step).isEqualTo(exp.get("step").asLong());
              break;
            case "otp-hash":
              long v = in.get("version").asLong();
              Keyring kr = Vectors.keyring(in.get("root_hex").asText(), v, VersionState.ACTIVE);
              assertThat(
                      OtpChallenge.hash(
                          kr,
                          v,
                          in.get("challenge_id").asText(),
                          in.get("code").asText().toCharArray()))
                  .isEqualTo(exp.get("hash").asText());
              break;
            case "otp-generate-code":
              generateCode(in, exp);
              break;
            case "otp-check":
              JsonNode hi = in.get("hash_inputs");
              JsonNode st = in.get("state");
              Keyring k2 =
                  Vectors.keyring(
                      hi.get("root_hex").asText(), hi.get("version").asLong(), VersionState.ACTIVE);
              OtpChallenge.State state =
                  new OtpChallenge.State(
                      st.get("hash").asText(),
                      st.get("expires_at").asLong(),
                      st.get("attempts").asInt(),
                      st.get("max_attempts").asInt(),
                      st.get("consumed").asBoolean());
              OtpChallenge.check(
                  k2,
                  hi.get("version").asLong(),
                  hi.get("challenge_id").asText(),
                  state,
                  in.get("code").asText().toCharArray(),
                  in.get("now").asLong());
              assertThat(exp.get("valid").asBoolean()).isTrue();
              break;
            case "otp-resend":
              OtpChallenge.checkResend(
                  in.get("last_sent_at").asLong(),
                  in.get("now").asLong(),
                  in.get("cooldown").asLong());
              assertThat(exp.get("allowed").asBoolean()).isTrue();
              break;
            case "recovery-generate":
              assertThat(
                      new String(RecoveryCodes.generate(Hex.decode(in.get("random_hex").asText()))))
                  .isEqualTo(exp.get("code").asText());
              break;
            case "recovery-normalize":
              assertThat(RecoveryCodes.normalize(in.get("code").asText()))
                  .isEqualTo(exp.get("normalized").asText());
              break;
            case "recovery-hash":
              String phc =
                  RecoveryCodes.hash(
                      in.get("code").asText(), Hex.decode(in.get("salt_hex").asText()));
              assertThat(phc).isEqualTo(exp.get("phc").asText());
              String hashPart = phc.substring(phc.lastIndexOf('$') + 1);
              assertThat(Hex.encode(Base64.getDecoder().decode(hashPart)))
                  .isEqualTo(exp.get("hash_hex").asText());
              assertThat(RecoveryCodes.verify(in.get("code").asText(), phc)).isTrue();
              break;
            default:
              throw new AssertionError("operación sin implementar: " + op);
          }
        });
  }

  private static void generateCode(JsonNode in, JsonNode exp) {
    final JsonNode values = in.get("random_u32");
    final int[] consumed = {0};
    LongSupplier source =
        new LongSupplier() {
          @Override
          public long getAsLong() {
            return consumed[0] < values.size() ? values.get(consumed[0]++).asLong() : -1;
          }
        };
    char[] code = OtpChallenge.generateCode(in.get("digits").asInt(), source);
    assertThat(new String(code)).isEqualTo(exp.get("code").asText());
    assertThat(consumed[0]).isEqualTo(exp.get("consumed").asInt());
  }
}
