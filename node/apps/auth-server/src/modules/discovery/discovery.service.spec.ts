import { buildHarness } from "../../../test/support/harness";
import { DiscoveryService } from "./discovery.service";

describe("DiscoveryService", () => {
  it("anuncia los endpoints y capacidades de la oleada 5, y nada prohibido", async () => {
    const h = await buildHarness({ ISSUER_URL: "https://auth.example.com/" });
    await h.signing.rotateIfDue();
    const d = new DiscoveryService(h.config, h.signing);
    const oidc = await d.openidConfiguration();
    expect(oidc).toMatchObject({
      issuer: "https://auth.example.com",
      jwks_uri: "https://auth.example.com/.well-known/jwks.json",
      authorization_endpoint: "https://auth.example.com/oauth2/authorize",
      token_endpoint: "https://auth.example.com/oauth2/token",
      introspection_endpoint: "https://auth.example.com/oauth2/introspect",
      revocation_endpoint: "https://auth.example.com/oauth2/revoke",
      pushed_authorization_request_endpoint: "https://auth.example.com/oauth2/par",
      userinfo_endpoint: "https://auth.example.com/userinfo",
      end_session_endpoint: "https://auth.example.com/oauth2/logout",
      response_types_supported: ["code"],
      code_challenge_methods_supported: ["S256"],
      subject_types_supported: ["public"],
      id_token_signing_alg_values_supported: ["ES256"],
      authorization_response_iss_parameter_supported: true,
    });
    const grants = oidc.grant_types_supported;
    expect(grants).toHaveLength(7);
    expect(grants).toContain("urn:guardian:grant-type:app-attestation");
    expect(grants).not.toContain("implicit");
    expect(grants).not.toContain("password");
    expect(oidc.device_authorization_endpoint).toBe(
      "https://auth.example.com/oauth2/device_authorization",
    );
    expect(grants).toContain("urn:ietf:params:oauth:grant-type:device_code");
    expect(oidc.token_endpoint_auth_methods_supported).not.toContain("tls_client_auth");
    expect(d.oauthAuthorizationServer().issuer).toBe("https://auth.example.com");
    expect(Object.keys(d.oauthAuthorizationServer())).not.toContain("subject_types_supported");
  });
});
