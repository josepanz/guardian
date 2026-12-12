import { buildHarness } from "../../../test/support/harness";
import { DiscoveryService } from "./discovery.service";

describe("DiscoveryService", () => {
  it("anuncia solo issuer, jwks_uri y algoritmos publicados; ningún endpoint de la oleada 5", async () => {
    const h = await buildHarness({ ISSUER_URL: "https://auth.example.com/" });
    await h.signing.rotateIfDue();
    const d = new DiscoveryService(h.config, h.signing);
    const oidc = await d.openidConfiguration();
    expect(oidc).toEqual({
      issuer: "https://auth.example.com",
      jwks_uri: "https://auth.example.com/.well-known/jwks.json",
      response_types_supported: [],
      subject_types_supported: ["public"],
      id_token_signing_alg_values_supported: ["ES256"],
    });
    for (const doc of [oidc, d.oauthAuthorizationServer()]) {
      const keys = Object.keys(doc);
      for (const forbidden of [
        "authorization_endpoint",
        "token_endpoint",
        "userinfo_endpoint",
        "introspection_endpoint",
      ]) {
        expect(keys).not.toContain(forbidden);
      }
    }
    expect(d.oauthAuthorizationServer().issuer).toBe("https://auth.example.com");
  });
});
