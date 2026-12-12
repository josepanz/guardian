package io.github.josepanz.guardian.core.grs;

import static org.assertj.core.api.Assertions.assertThat;

import com.fasterxml.jackson.databind.JsonNode;
import io.github.josepanz.guardian.core.GuardianException;
import io.github.josepanz.guardian.core.codec.B64u;
import io.github.josepanz.guardian.core.codec.Hex;
import io.github.josepanz.guardian.core.crypto.Hmac;
import io.github.josepanz.guardian.core.gkd.Keyring;
import io.github.josepanz.guardian.core.gkd.Purpose;
import io.github.josepanz.guardian.core.gkd.VersionState;
import io.github.josepanz.guardian.core.vectors.Vectors;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.function.LongSupplier;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.TestFactory;

/**
 * GRS-1 contra {@code grs1.json}: claves HMAC, canonical (ruta, query, request), firma HMAC y
 * Ed25519 (byte a byte), verificación de los tres esquemas (ES256 se verifica, no se compara) y
 * secuencias anti-replay.
 */
class Grs1VectorsTest {

  static Grs1Request request(JsonNode r) {
    List<String[]> headers = new ArrayList<String[]>();
    for (JsonNode h : r.get("headers")) {
      headers.add(new String[] {h.get(0).asText(), h.get(1).asText()});
    }
    return new Grs1Request(
        r.get("method").asText(),
        r.get("target").asText(),
        headers,
        Hex.decode(r.get("body_hex").asText()));
  }

  static List<String> strings(JsonNode arr) {
    List<String> out = new ArrayList<String>();
    for (JsonNode s : arr) {
      out.add(s.asText());
    }
    return out;
  }

  static Map<String, Grs1Key> keys(JsonNode node) {
    Map<String, Grs1Key> out = new HashMap<String, Grs1Key>();
    for (Iterator<Map.Entry<String, JsonNode>> it = node.fields(); it.hasNext(); ) {
      Map.Entry<String, JsonNode> e = it.next();
      JsonNode k = e.getValue();
      String alg = k.get("alg").asText();
      if ("hmac".equals(alg)) {
        out.put(e.getKey(), Grs1Key.hmac(Hex.decode(k.get("key_hex").asText())));
      } else if ("es256".equals(alg)) {
        out.put(
            e.getKey(),
            Grs1Key.es256Public(
                Hex.decode(k.get("x_hex").asText()), Hex.decode(k.get("y_hex").asText())));
      } else if ("ed25519".equals(alg)) {
        out.put(e.getKey(), Grs1Key.ed25519Public(Hex.decode(k.get("public_hex").asText())));
      } else {
        throw new AssertionError("alg desconocido en el vector: " + alg);
      }
    }
    return out;
  }

  @TestFactory
  List<DynamicTest> grs1ConformeALosVectores() {
    return Vectors.tests(
        "grs1.json",
        (op, in, exp) -> {
          switch (op) {
            case "grs1-hmac-key":
              hmacKey(in, exp);
              break;
            case "grs1-canonical-path":
              assertThat(Grs1.canonicalPath(in.get("path").asText()))
                  .isEqualTo(exp.get("canonical").asText());
              break;
            case "grs1-canonical-query":
              assertThat(Grs1.canonicalQuery(in.get("query").asText()))
                  .isEqualTo(exp.get("canonical").asText());
              break;
            case "grs1-canonical-request":
              Grs1Request req = request(in.get("request"));
              String canonical =
                  Grs1.canonicalRequest(
                      req,
                      strings(in.get("signed_headers")),
                      in.get("ts").asText(),
                      in.get("nonce").asText());
              assertThat(canonical).isEqualTo(exp.get("canonical").asText());
              assertThat(Hex.encode(Hmac.digest(req.body())))
                  .isEqualTo(exp.get("body_sha256_hex").asText());
              break;
            case "grs1-sign":
              sign(in, exp);
              break;
            case "grs1-verify":
              Grs1Verifier verifier =
                  new Grs1Verifier(
                      keys(in.get("keys")), in.get("skew").asLong(), new MemoryNonceStore());
              Grs1Verifier.Result r =
                  verifier.verify(
                      request(in.get("request")),
                      in.get("authorization").asText(),
                      in.get("now").asLong());
              assertThat(exp.get("valid").asBoolean()).isTrue();
              assertThat(r.kid()).isEqualTo(exp.get("kid").asText());
              assertThat(r.nonce()).isEqualTo(exp.get("nonce").asText());
              break;
            case "grs1-verify-sequence":
              sequence(in, exp);
              break;
            default:
              throw new AssertionError("operación sin implementar: " + op);
          }
        });
  }

  private static void hmacKey(JsonNode in, JsonNode exp) {
    byte[] key;
    if ("webhook".equals(in.get("mode").asText())) {
      long v = in.get("version").asLong();
      Keyring kr = Vectors.keyring(in.get("root_hex").asText(), v, VersionState.ACTIVE);
      JsonNode seg = in.get("segments");
      key = kr.deriveForIssue(Purpose.WEBHOOK, v, seg.get(0).asText(), seg.get(1).asText());
      assertThat(Grs1.webhookKey(kr, v, "acme", "e1")).isEqualTo(key);
    } else {
      key = Grs1.apiKeyHmacKey(in.get("secret").asText().toCharArray());
    }
    assertThat(Hex.encode(key)).isEqualTo(exp.get("key_hex").asText());
  }

  private static void sign(JsonNode in, JsonNode exp) {
    JsonNode k = in.get("key");
    Grs1Key key =
        k.has("seed_hex")
            ? Grs1Key.ed25519Seed(Hex.decode(k.get("seed_hex").asText()))
            : Grs1Key.hmac(Hex.decode(k.get("key_hex").asText()));
    assertThat(key.scheme().wire()).isEqualTo(in.get("scheme").asText());
    Grs1.Signed s =
        Grs1.sign(
            key,
            in.get("kid").asText(),
            in.get("ts").asText(),
            Hex.decode(in.get("nonce_hex").asText()),
            request(in.get("request")),
            strings(in.get("signed_headers")));
    assertThat(s.nonce()).isEqualTo(exp.get("nonce").asText());
    assertThat(s.canonical()).isEqualTo(exp.get("canonical").asText());
    assertThat(B64u.encode(s.signature())).isEqualTo(exp.get("signature").asText());
    assertThat(s.authorization()).isEqualTo(exp.get("authorization").asText());
  }

  private static void sequence(JsonNode in, JsonNode exp) {
    final boolean[] available = {true};
    final long[] clock = {0};
    NonceStore store =
        new NonceStore() {
          private final MemoryNonceStore inner =
              new MemoryNonceStore(
                  new LongSupplier() {
                    @Override
                    public long getAsLong() {
                      return clock[0];
                    }
                  });

          @Override
          public boolean putIfAbsent(String key, long ttlSeconds) {
            if (!available[0]) {
              throw new GuardianException("STORE_UNAVAILABLE");
            }
            return inner.putIfAbsent(key, ttlSeconds);
          }
        };
    Grs1Verifier verifier = new Grs1Verifier(keys(in.get("keys")), in.get("skew").asLong(), store);
    JsonNode events = in.get("events");
    JsonNode results = exp.get("results");
    assertThat(events.size()).isEqualTo(results.size());
    for (int i = 0; i < events.size(); i++) {
      JsonNode e = events.get(i);
      clock[0] = e.get("now").asLong();
      available[0] = e.get("store_available").asBoolean();
      String actual;
      try {
        verifier.verify(
            request(e.get("request")), e.get("authorization").asText(), e.get("now").asLong());
        actual = "accepted";
      } catch (GuardianException ex) {
        actual = ex.getCode();
      }
      JsonNode want = results.get(i);
      String expected = want.has("accepted") ? "accepted" : want.get("error").asText();
      assertThat(actual).as("evento " + i).isEqualTo(expected);
    }
  }
}
