import {
  clientProblems,
  isValidOrigin,
  isValidRedirectUri,
  type ClientDraft,
} from "./oauth-client-rules";

const ctx = { isProduction: false, accessTokenMaxTtlSeconds: 900 };
const prod = { isProduction: true, accessTokenMaxTtlSeconds: 900 };
const base: ClientDraft = {
  type: "public",
  tokenEndpointAuthMethod: "none",
  redirectUris: ["https://app.example.com/cb"],
  postLogoutRedirectUris: [],
  allowedOrigins: ["https://app.example.com"],
  grantTypes: ["authorization_code", "refresh_token"],
  scopes: ["openid"],
  audiences: ["https://api.example.com"],
  accessTokenTtlSeconds: 600,
  refreshAbsoluteTtlSeconds: 2_592_000,
  refreshIdleTtlSeconds: 604_800,
  cookieSession: false,
};

describe("redirect URIs (coincidencia exacta)", () => {
  it.each([
    "https://app.example.com/cb",
    "https://app.example.com:8443/cb?x=1",
    "https://app.example.com",
  ])("acepta %s", (uri) => {
    expect(isValidRedirectUri(uri, true)).toBe(true);
  });

  it.each([
    "https://*.example.com/cb",
    "https://app.example.com/*",
    "https://app.example.com/cb#f",
    "https://u:p@app.example.com/cb",
    "http://app.example.com/cb",
    "ftp://app.example.com/cb",
    "javascript:alert(1)",
    "/relativa",
    "",
    "https://app.example.com/a b",
    "https://app.example.com/a\\b",
    `https://app.example.com/${"a".repeat(2100)}`,
  ])("rechaza %s", (uri) => {
    expect(isValidRedirectUri(uri, true)).toBe(false);
  });

  it("http solo a loopback y solo fuera de producción", () => {
    for (const uri of [
      "http://localhost:5173/cb",
      "http://127.0.0.1:3000/cb",
      "http://[::1]:3000/cb",
    ]) {
      expect(isValidRedirectUri(uri, false)).toBe(true);
      expect(isValidRedirectUri(uri, true)).toBe(false);
    }
    expect(isValidRedirectUri("http://app.example.com/cb", false)).toBe(false);
  });

  it("origen: solo esquema://host[:puerto], sin path ni comodines", () => {
    expect(isValidOrigin("https://app.example.com", true)).toBe(true);
    expect(isValidOrigin("https://app.example.com/", true)).toBe(false);
    expect(isValidOrigin("https://app.example.com/x", true)).toBe(false);
    expect(isValidOrigin("https://*.example.com", true)).toBe(false);
  });
});

describe("clientProblems", () => {
  it("un cliente público con authorization_code y refresh es válido", () => {
    expect(clientProblems(base, ctx)).toEqual([]);
  });

  it("los grants prohibidos o desconocidos se rechazan", () => {
    for (const g of ["implicit", "password", "device_code", "urn:x"]) {
      expect(clientProblems({ ...base, grantTypes: [g] }, ctx)).toContain("grantTypes");
    }
    expect(clientProblems({ ...base, grantTypes: [] }, ctx)).toContain("grantTypes");
    expect(
      clientProblems({ ...base, grantTypes: ["authorization_code", "authorization_code"] }, ctx),
    ).toContain("grantTypes");
  });

  it("el cliente público no usa grants que exigen autenticarlo y su método es none", () => {
    expect(
      clientProblems({ ...base, grantTypes: ["client_credentials"], redirectUris: [] }, ctx),
    ).toContain("grantTypes.public");
    expect(
      clientProblems({ ...base, tokenEndpointAuthMethod: "client_secret_basic" }, ctx),
    ).toContain("tokenEndpointAuthMethod");
    expect(
      clientProblems({ ...base, type: "confidential", tokenEndpointAuthMethod: "none" }, ctx),
    ).toContain("tokenEndpointAuthMethod");
    expect(
      clientProblems(
        { ...base, type: "confidential", tokenEndpointAuthMethod: "gak1_api_key" },
        ctx,
      ),
    ).toContain("tokenEndpointAuthMethod");
  });

  it("redirect URIs: obligatorias con authorization_code y sobrantes sin él; tope y duplicados", () => {
    expect(clientProblems({ ...base, redirectUris: [] }, ctx)).toContain("redirectUris.required");
    expect(
      clientProblems(
        {
          ...base,
          type: "confidential",
          tokenEndpointAuthMethod: "client_secret_basic",
          grantTypes: ["client_credentials"],
        },
        ctx,
      ),
    ).toContain("redirectUris.unused");
    const many = Array.from({ length: 21 }, (_, i) => `https://a.example.com/${String(i)}`);
    expect(clientProblems({ ...base, redirectUris: many }, ctx)).toContain("redirectUris");
    expect(
      clientProblems(
        { ...base, redirectUris: ["https://a.example.com/x", "https://a.example.com/x"] },
        ctx,
      ),
    ).toContain("redirectUris");
  });

  it("producción exige https también para los orígenes y los post-logout", () => {
    const loopback = { ...base, redirectUris: ["http://localhost:5173/cb"] };
    expect(clientProblems(loopback, ctx)).toEqual([]);
    expect(clientProblems(loopback, prod)).toContain("redirectUris");
    expect(
      clientProblems({ ...base, postLogoutRedirectUris: ["http://x.example.com/"] }, ctx),
    ).toContain("postLogoutRedirectUris");
    expect(clientProblems({ ...base, allowedOrigins: ["https://*.example.com"] }, ctx)).toContain(
      "allowedOrigins",
    );
  });

  it("scopes, audiencias y TTL en rango", () => {
    expect(clientProblems({ ...base, scopes: ["a b"] }, ctx)).toContain("scopes");
    expect(clientProblems({ ...base, scopes: ['a"b'] }, ctx)).toContain("scopes");
    expect(clientProblems({ ...base, audiences: ["https://*.example.com"] }, ctx)).toContain(
      "audiences",
    );
    expect(clientProblems({ ...base, accessTokenTtlSeconds: 60 }, ctx)).toContain(
      "accessTokenTtlSeconds",
    );
    expect(clientProblems({ ...base, accessTokenTtlSeconds: 901 }, ctx)).toContain(
      "accessTokenTtlSeconds",
    );
    expect(
      clientProblems(
        { ...base, refreshIdleTtlSeconds: 3_000_000, refreshAbsoluteTtlSeconds: 2_000_000 },
        ctx,
      ),
    ).toContain("refreshIdleTtlSeconds");
  });

  it("cookieSession (BFF) solo para clientes públicos", () => {
    expect(
      clientProblems(
        {
          ...base,
          type: "confidential",
          tokenEndpointAuthMethod: "client_secret_basic",
          cookieSession: true,
        },
        ctx,
      ),
    ).toContain("cookieSession");
  });
  it("device_code: grant permitido sin redirect URIs y refresh_token sobre él", () => {
    const device: ClientDraft = {
      ...base,
      redirectUris: [],
      allowedOrigins: [],
      grantTypes: ["urn:ietf:params:oauth:grant-type:device_code", "refresh_token"],
    };
    expect(clientProblems(device, ctx)).toEqual([]);
    // refresh_token sigue sin valer solo: necesita authorization_code o device_code
    expect(clientProblems({ ...device, grantTypes: ["refresh_token"] }, ctx)).toContain(
      "grantTypes.refresh",
    );
    // un confidencial también puede usar el device grant
    expect(
      clientProblems(
        {
          ...device,
          type: "confidential",
          tokenEndpointAuthMethod: "client_secret_basic",
          grantTypes: ["urn:ietf:params:oauth:grant-type:device_code"],
        },
        ctx,
      ),
    ).toEqual([]);
  });

  it("perfil de firma: hybrid exige SIGNING_ALG ES256 y ningún perfil no clásico va con sesión BFF", () => {
    expect(clientProblems({ ...base, tokenProfile: "pq" }, ctx)).toEqual([]);
    expect(clientProblems({ ...base, tokenProfile: null }, ctx)).toEqual([]);
    expect(
      clientProblems({ ...base, tokenProfile: "hybrid" }, { ...ctx, signingAlg: "ES256" }),
    ).toEqual([]);
    expect(
      clientProblems({ ...base, tokenProfile: "hybrid" }, { ...ctx, signingAlg: "RS256" }),
    ).toContain("tokenProfile.hybrid");
    expect(clientProblems({ ...base, cookieSession: true, tokenProfile: "pq" }, ctx)).toContain(
      "tokenProfile.cookieSession",
    );
    expect(clientProblems({ ...base, cookieSession: true, tokenProfile: "classic" }, ctx)).toEqual(
      [],
    );
  });
});
