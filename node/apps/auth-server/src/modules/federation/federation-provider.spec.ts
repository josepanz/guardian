import {
  FEDERATION_PRESETS,
  acceptedAudiences,
  appleDisplayName,
  applyPreset,
  claimIsTrue,
  hostedDomainAllowed,
  providerConfigProblems,
  providerOf,
} from "./federation-provider";

describe("federation-provider", () => {
  it("claimIsTrue: booleano o el texto exacto 'true' (Apple), nada más", () => {
    expect(claimIsTrue(true)).toBe(true);
    expect(claimIsTrue("true")).toBe(true);
    for (const v of [false, "false", "TRUE", "1", 1, undefined, null, {}]) {
      expect(claimIsTrue(v)).toBe(false);
    }
  });

  it("hd de Google: sin dominios permitidos no restringe; con ellos exige el claim (sin mayúsculas)", () => {
    expect(hostedDomainAllowed({}, {})).toBe(true);
    const cfg = { allowedHostedDomains: ["Example.com", "example.org"] };
    expect(hostedDomainAllowed(cfg, { hd: "example.com" })).toBe(true);
    expect(hostedDomainAllowed(cfg, { hd: "EXAMPLE.ORG" })).toBe(true);
    expect(hostedDomainAllowed(cfg, { hd: "evil.example.net" })).toBe(false);
    expect(hostedDomainAllowed(cfg, {})).toBe(false); // cuenta gmail.com: sin hd
    expect(hostedDomainAllowed(cfg, { hd: ["example.com"] })).toBe(false);
  });

  it("audiencias aceptadas: el clientId más la lista; sin clientId solo la lista", () => {
    expect(acceptedAudiences({ clientId: "web", audiences: ["app", 1, "app2"] })).toEqual([
      "web",
      "app",
      "app2",
    ]);
    expect(acceptedAudiences({})).toEqual([]);
  });

  it("el nombre de Apple se sanea: texto, sin control, máximo 100; lo inválido se ignora", () => {
    const user = (first: unknown, last: unknown): string =>
      JSON.stringify({ name: { firstName: first, lastName: last }, email: "x@example.com" });
    expect(appleDisplayName(user("Ada", "Lovelace"))).toBe("Ada Lovelace");
    expect(appleDisplayName(user("Ada", undefined))).toBe("Ada");
    expect(appleDisplayName(user("A\u0000d\na", "L"))).toBe("Ada L");
    expect(appleDisplayName(user("x".repeat(500), ""))).toHaveLength(100);
    for (const bad of [
      undefined,
      "",
      "{no json",
      "[]",
      "null",
      '{"name":"texto"}',
      user(1, 2),
      user(" ", " "),
    ]) {
      expect(appleDisplayName(bad)).toBeUndefined();
    }
    expect(appleDisplayName(`{"name":{"firstName":"${"a".repeat(5000)}"}}`)).toBeUndefined();
    // el texto se devuelve tal cual (la UI lo muestra como texto, nunca como HTML)
    expect(appleDisplayName(user("<b>x</b>", "y"))).toBe("<b>x</b> y");
  });

  it("el preset gana sobre lo que mande el cliente para issuer, endpoints y scopes", () => {
    const cfg = applyPreset("google", {
      clientId: "id",
      issuer: "https://evil.example.org",
      tokenEndpoint: "https://evil.example.org/token",
      scope: "openid",
      allowedHostedDomains: ["example.com"],
    });
    expect(cfg).toMatchObject({
      provider: "google",
      issuer: "https://accounts.google.com",
      tokenEndpoint: "https://oauth2.googleapis.com/token",
      jwksUri: "https://www.googleapis.com/oauth2/v3/certs",
      scope: "openid email profile",
      clientId: "id",
      allowedHostedDomains: ["example.com"],
    });
    expect(applyPreset("apple", {})).toMatchObject({
      provider: "apple",
      issuer: "https://appleid.apple.com",
      tokenEndpoint: "https://appleid.apple.com/auth/token",
      jwksUri: "https://appleid.apple.com/auth/keys",
      scope: "name email",
    });
    expect(providerOf(cfg)).toBe("google");
    expect(providerOf({ provider: "otro" })).toBeUndefined();
  });

  it("cada preset declara los hosts de salida de su token endpoint y JWKS", () => {
    for (const preset of Object.values(FEDERATION_PRESETS)) {
      for (const key of ["tokenEndpoint", "jwksUri"]) {
        expect(preset.outboundHosts).toContain(new URL(String(preset.config[key])).host);
      }
    }
    expect(FEDERATION_PRESETS.google.outboundHosts).toEqual([
      "accounts.google.com",
      "oauth2.googleapis.com",
      "www.googleapis.com",
    ]);
  });

  describe("providerConfigProblems (razones cerradas: nombres de campo)", () => {
    const google = applyPreset("google", { clientId: "id" });
    const apple = applyPreset("apple", { clientId: "svc", teamId: "T", keyId: "K" });

    it("configs completas no tienen problemas", () => {
      expect(providerConfigProblems(google, true)).toEqual([]);
      expect(providerConfigProblems(apple, true)).toEqual([]);
      expect(providerConfigProblems({ issuer: "https://idp.example.com" }, false)).toEqual([]);
    });

    it("exige el secreto, Team ID y Key ID de Apple, y el issuer del proveedor", () => {
      expect(providerConfigProblems(google, false)).toEqual(["secret"]);
      expect(
        providerConfigProblems({ ...apple, teamId: undefined, keyId: undefined }, true),
      ).toEqual(["config.teamId", "config.keyId"]);
      expect(
        providerConfigProblems({ ...google, issuer: "https://evil.example.org" }, true),
      ).toEqual(["config.issuer"]);
      expect(providerConfigProblems({ ...google, provider: "facebook" }, true)).toEqual([
        "config.provider",
      ]);
    });

    it("nativeClientIds (login nativo): lista de client IDs de las apps, en Google, Apple y OIDC genérico", () => {
      const ids = ["1234-ios.apps.example.com", "com.example.app"];
      expect(providerConfigProblems({ ...google, nativeClientIds: ids }, true)).toEqual([]);
      expect(providerConfigProblems({ ...apple, nativeClientIds: ids }, true)).toEqual([]);
      expect(providerConfigProblems({ nativeClientIds: ids }, false)).toEqual([]);
      for (const bad of ["ios", ["con espacio"], [1], Array.from({ length: 21 }, () => "a.b")]) {
        expect(providerConfigProblems({ ...google, nativeClientIds: bad }, true)).toEqual([
          "config.nativeClientIds",
        ]);
      }
    });

    it("valida las listas y el flag de vinculación; hd es de Google y audiences de Apple", () => {
      expect(
        providerConfigProblems({ ...google, allowedHostedDomains: ["no es host"] }, true),
      ).toEqual(["config.allowedHostedDomains"]);
      expect(
        providerConfigProblems({ ...google, allowedHostedDomains: "example.com" }, true),
      ).toEqual(["config.allowedHostedDomains"]);
      expect(
        providerConfigProblems({ ...apple, audiences: ["com.example.app", "x y"] }, true),
      ).toEqual(["config.audiences"]);
      expect(providerConfigProblems({ ...google, audiences: ["com.example.app"] }, true)).toEqual([
        "config.audiences",
      ]);
      expect(
        providerConfigProblems({ ...apple, allowedHostedDomains: ["example.com"] }, true),
      ).toEqual(["config.allowedHostedDomains"]);
      expect(providerConfigProblems({ ...google, linkByVerifiedEmail: "yes" }, true)).toEqual([
        "config.linkByVerifiedEmail",
      ]);
      expect(
        providerConfigProblems(
          { ...google, allowedHostedDomains: Array(21).fill("example.com") },
          true,
        ),
      ).toEqual(["config.allowedHostedDomains"]);
    });
  });
});
