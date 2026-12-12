package io.github.josepanz.guardian.core.grs;

import static org.assertj.core.api.Assertions.assertThat;

import com.fasterxml.jackson.databind.JsonNode;
import io.github.josepanz.guardian.core.codec.B64u;
import io.github.josepanz.guardian.core.codec.Hex;
import io.github.josepanz.guardian.core.vectors.Vectors;
import java.util.List;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.TestFactory;

/**
 * REMOTE-VERIFIER contra {@code remote-verifier.json}: claves por dirección, firma byte a byte del
 * pedido y de la respuesta, y verificación de ambos sentidos con sus rechazos.
 */
class RemoteVerifier1VectorsTest {

  private static RemoteVerifier1.Call call(JsonNode c) {
    return new RemoteVerifier1.Call(
        c.get("method").asText(), c.get("target").asText(), c.get("host").asText());
  }

  private static void signed(Grs1.Signed s, JsonNode exp) {
    assertThat(s.nonce()).isEqualTo(exp.get("nonce").asText());
    assertThat(s.canonical()).isEqualTo(exp.get("canonical").asText());
    assertThat(B64u.encode(s.signature())).isEqualTo(exp.get("signature").asText());
    assertThat(s.authorization()).isEqualTo(exp.get("authorization").asText());
  }

  @TestFactory
  List<DynamicTest> remoteVerifierConformeALosVectores() {
    return Vectors.tests(
        "remote-verifier.json",
        (op, in, exp) -> {
          byte[] shared = Hex.decode(in.get("shared_hex").asText());
          switch (op) {
            case "rv-direction-key":
              assertThat(Hex.encode(RemoteVerifier1.key(shared, in.get("direction").asText())))
                  .isEqualTo(exp.get("key_hex").asText());
              break;
            case "rv-sign-request":
              signed(
                  RemoteVerifier1.signRequest(
                      shared,
                      call(in.get("call")),
                      Hex.decode(in.get("body_hex").asText()),
                      in.get("ts").asText(),
                      Hex.decode(in.get("nonce_hex").asText())),
                  exp);
              break;
            case "rv-verify-request":
              Grs1Verifier.Result rq =
                  RemoteVerifier1.verifyRequest(
                      shared,
                      call(in.get("call")),
                      in.get("content_type").asText(),
                      Hex.decode(in.get("body_hex").asText()),
                      in.get("authorization").asText(),
                      in.get("now").asLong(),
                      in.get("skew").asLong(),
                      new MemoryNonceStore());
              assertThat(rq.kid()).isEqualTo(exp.get("kid").asText());
              assertThat(rq.nonce()).isEqualTo(exp.get("nonce").asText());
              break;
            case "rv-sign-response":
              Grs1.Signed rs =
                  RemoteVerifier1.signResponse(
                      shared,
                      call(in.get("call")),
                      in.get("content_type").asText(),
                      Hex.decode(in.get("body_hex").asText()),
                      in.get("request_nonce").asText(),
                      in.get("ts").asText(),
                      Hex.decode(in.get("nonce_hex").asText()));
              signed(rs, exp);
              assertThat(in.get("request_nonce").asText())
                  .isEqualTo(exp.get("request_nonce_header").asText());
              break;
            case "rv-verify-response":
              JsonNode res = in.get("response");
              Grs1Verifier.Result r =
                  RemoteVerifier1.verifyResponse(
                      shared,
                      call(in.get("call")),
                      in.get("request_nonce").asText(),
                      res.get("authorization").asText(),
                      res.get("request_nonce_header").asText(),
                      res.get("content_type").asText(),
                      Hex.decode(res.get("body_hex").asText()),
                      in.get("now").asLong(),
                      in.get("skew").asLong());
              assertThat(r.kid()).isEqualTo(exp.get("kid").asText());
              assertThat(r.nonce()).isEqualTo(exp.get("nonce").asText());
              break;
            default:
              throw new AssertionError("operación sin implementar: " + op);
          }
        });
  }
}
