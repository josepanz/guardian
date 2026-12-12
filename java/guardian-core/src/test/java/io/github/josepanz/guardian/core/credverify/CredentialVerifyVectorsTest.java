package io.github.josepanz.guardian.core.credverify;

import static org.assertj.core.api.Assertions.assertThat;

import com.fasterxml.jackson.databind.JsonNode;
import io.github.josepanz.guardian.core.codec.Hex;
import io.github.josepanz.guardian.core.grs.Grs1;
import io.github.josepanz.guardian.core.grs.Grs1Key;
import io.github.josepanz.guardian.core.grs.Grs1Verifier;
import io.github.josepanz.guardian.core.json.Json;
import io.github.josepanz.guardian.core.vectors.Vectors;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;

/**
 * CREDENTIAL-VERIFY contra {@code credential-verify.json}: validación del pedido, partición del
 * canonical, verificación de insumos GRS-1, TTL y clave de caché. Los vectores se leen del archivo;
 * cada uno es un test dinámico.
 */
class CredentialVerifyVectorsTest {

  private static final AtomicInteger EXECUTED = new AtomicInteger();

  private static Map<String, Grs1Key> keys(JsonNode k) {
    Map<String, Grs1Key> out = new HashMap<String, Grs1Key>();
    for (Iterator<Map.Entry<String, JsonNode>> it = k.fields(); it.hasNext(); ) {
      Map.Entry<String, JsonNode> e = it.next();
      JsonNode v = e.getValue();
      switch (v.get("alg").asText()) {
        case "hmac":
          out.put(e.getKey(), Grs1Key.hmac(Hex.decode(v.get("key_hex").asText())));
          break;
        case "es256":
          out.put(
              e.getKey(),
              Grs1Key.es256Public(
                  Hex.decode(v.get("x_hex").asText()), Hex.decode(v.get("y_hex").asText())));
          break;
        default:
          out.put(e.getKey(), Grs1Key.ed25519Public(Hex.decode(v.get("public_hex").asText())));
      }
    }
    return out;
  }

  private static VerifyRequest check(JsonNode request) {
    return CredentialVerify.checkRequest(Json.parse(request.toString()));
  }

  @TestFactory
  List<DynamicTest> credentialVerifyConformeALosVectores() {
    List<DynamicTest> tests =
        Vectors.tests(
            "credential-verify.json",
            (op, in, exp) -> {
              EXECUTED.incrementAndGet();
              switch (op) {
                case "cv-request-check":
                  assertThat(check(in.get("request")).type()).isEqualTo(exp.get("type").asText());
                  break;
                case "cv-canonical-parse":
                  Grs1.CanonicalParts p = Grs1.parseCanonical(in.get("canonical").asText());
                  assertThat(p.method()).isEqualTo(exp.get("method").asText());
                  assertThat(p.ts()).isEqualTo(exp.get("ts").asText());
                  assertThat(p.nonce()).isEqualTo(exp.get("nonce").asText());
                  List<String> names = new ArrayList<String>();
                  exp.get("signed_headers").forEach(n -> names.add(n.asText()));
                  assertThat(p.signedHeaders()).isEqualTo(names);
                  break;
                case "cv-grs-verify":
                  VerifyRequest req = check(in.get("request"));
                  if (!"grs1".equals(req.type())) {
                    throw new io.github.josepanz.guardian.core.GuardianException("BAD_TYPE");
                  }
                  Grs1Verifier.Result r =
                      Grs1Verifier.verifyCanonical(
                          req.field("scheme"),
                          req.field("kid"),
                          req.field("canonical"),
                          req.field("signature"),
                          keys(in.get("keys")),
                          in.get("now").asLong(),
                          in.get("skew").asLong());
                  assertThat(r.kid()).isEqualTo(exp.get("kid").asText());
                  assertThat(r.nonce()).isEqualTo(exp.get("nonce").asText());
                  break;
                case "cv-cache-ttl":
                  JsonNode e = in.get("exp");
                  assertThat(
                          CredentialVerify.cacheTtl(
                              in.get("type").asText(),
                              in.get("now").asLong(),
                              in.get("configured_ttl").asLong(),
                              e == null || e.isNull() ? null : Long.valueOf(e.asLong())))
                      .isEqualTo(exp.get("cache_ttl").asInt());
                  break;
                case "cv-cache-key":
                  assertThat(
                          CredentialVerify.cacheKey(
                              in.get("type").asText(), in.get("credential").asText()))
                      .isEqualTo(exp.get("key").asText());
                  break;
                default:
                  throw new AssertionError("operación desconocida: " + op);
              }
            });
    assertThat(tests).hasSize(70);
    return tests;
  }

  @Test
  void ipv6ConDireccionMapeadaEsLiteralValido() {
    assertThat(CredentialVerify.isIpLiteral("::ffff:192.0.2.1")).isTrue();
    assertThat(CredentialVerify.isIpLiteral("2001:db8::1")).isTrue();
    assertThat(CredentialVerify.isIpLiteral("01.2.3.4")).isFalse();
    assertThat(CredentialVerify.isIpLiteral("example.com")).isFalse();
  }
}
