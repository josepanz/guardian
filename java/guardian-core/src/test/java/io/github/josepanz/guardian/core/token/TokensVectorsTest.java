package io.github.josepanz.guardian.core.token;

import static org.assertj.core.api.Assertions.assertThat;

import com.fasterxml.jackson.databind.JsonNode;
import com.nimbusds.jose.jwk.JWKSet;
import io.github.josepanz.guardian.core.GuardianException;
import io.github.josepanz.guardian.core.codec.Hex;
import io.github.josepanz.guardian.core.gkd.Keyring;
import io.github.josepanz.guardian.core.gkd.VersionState;
import io.github.josepanz.guardian.core.vectors.Vectors;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.TestFactory;

/**
 * TOKENS contra {@code tokens.json}: hash de refresh, rotación, CSRF, Origin, cookies, CORS y JWT
 * de acceso.
 */
class TokensVectorsTest {

  static List<String> strings(JsonNode arr) {
    List<String> out = new ArrayList<String>();
    for (JsonNode s : arr) {
      out.add(s.asText());
    }
    return out;
  }

  @TestFactory
  List<DynamicTest> tokensConformeALosVectores() {
    return Vectors.tests(
        "tokens.json",
        (op, in, exp) -> {
          switch (op) {
            case "refresh-hash":
              long v = in.get("version").asLong();
              Keyring kr = Vectors.keyring(in.get("root_hex").asText(), v, VersionState.ACTIVE);
              assertThat(RefreshTokens.hash(kr, v, in.get("token").asText().toCharArray()))
                  .isEqualTo(exp.get("hash").asText());
              break;
            case "refresh-sequence":
              refreshSequence(in, exp);
              break;
            case "csrf-issue":
              long v2 = in.get("version").asLong();
              Keyring k2 = Vectors.keyring(in.get("root_hex").asText(), v2, VersionState.ACTIVE);
              assertThat(
                      Csrf.issue(
                          k2, v2, in.get("sid").asText(), Hex.decode(in.get("rand_hex").asText())))
                  .isEqualTo(exp.get("token").asText());
              break;
            case "csrf-verify":
              Csrf.verify(
                  Vectors.keyring(in.get("root_hex").asText(), in.get("versions")),
                  in.get("token").asText(),
                  in.get("sid").asText());
              assertThat(exp.get("valid").asBoolean()).isTrue();
              break;
            case "csrf-origin":
              new OriginPolicy(strings(in.get("allowed_origins")))
                  .checkRequest(
                      Vectors.textOrNull(in.get("origin")),
                      Vectors.textOrNull(in.get("sec_fetch_site")));
              assertThat(exp.get("allowed").asBoolean()).isTrue();
              break;
            case "cookie":
              Cookies.Kind kind =
                  "access".equals(in.get("kind").asText())
                      ? Cookies.Kind.ACCESS
                      : Cookies.Kind.REFRESH;
              assertThat(
                      Cookies.setCookie(
                          kind,
                          in.get("value").asText(),
                          in.get("max_age").asLong(),
                          Vectors.textOrNull(in.get("same_site"))))
                  .isEqualTo(exp.get("set_cookie").asText());
              break;
            case "cors":
              Map<String, String> headers =
                  new OriginPolicy(strings(in.get("allowed_origins")))
                      .corsHeaders(Vectors.textOrNull(in.get("origin")));
              JsonNode want = exp.get("headers");
              assertThat(headers).hasSize(want.size());
              for (Iterator<Map.Entry<String, JsonNode>> it = want.fields(); it.hasNext(); ) {
                Map.Entry<String, JsonNode> e = it.next();
                assertThat(headers.get(e.getKey())).isEqualTo(e.getValue().asText());
              }
              break;
            case "jwt-verify":
              JWKSet jwks = JWKSet.parse("{\"keys\":" + in.get("jwks").toString() + "}");
              AccessTokenVerifier verifier =
                  new AccessTokenVerifier(
                      jwks,
                      in.get("issuer").asText(),
                      in.get("audience").asText(),
                      in.get("leeway").asLong());
              AccessTokenClaims claims =
                  verifier.verify(in.get("token").asText(), in.get("now").asLong());
              assertThat(exp.get("valid").asBoolean()).isTrue();
              assertThat(claims.subject()).isEqualTo(exp.get("sub").asText());
              assertThat(claims.jwtId()).isEqualTo(exp.get("jti").asText());
              break;
            default:
              throw new AssertionError("operación sin implementar: " + op);
          }
        });
  }

  private static void refreshSequence(JsonNode in, JsonNode exp) {
    long version = in.get("version").asLong();
    Keyring kr = Vectors.keyring(in.get("root_hex").asText(), version, VersionState.ACTIVE);
    RefreshRotation rotation =
        new RefreshRotation(
            kr, version, in.get("absolute_ttl").asLong(), in.get("idle_ttl").asLong());
    for (JsonNode i : in.get("initial")) {
      rotation.register(i.get(0).asText().toCharArray(), i.get(1).asText(), i.get(2).asLong());
    }
    JsonNode events = in.get("events");
    JsonNode results = exp.get("results");
    for (int i = 0; i < events.size(); i++) {
      JsonNode e = events.get(i);
      String actual;
      try {
        rotation.rotate(
            e.get("token").asText().toCharArray(),
            e.get("next_token").asText().toCharArray(),
            e.get("now").asLong());
        actual = "accepted";
      } catch (GuardianException ex) {
        actual = ex.getCode();
      }
      String expected =
          results.get(i).has("accepted") ? "accepted" : results.get(i).get("error").asText();
      assertThat(actual).as("evento " + i).isEqualTo(expected);
    }
  }
}
