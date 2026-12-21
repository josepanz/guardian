import {
  ACR_MFA,
  ACR_PHISHING_RESISTANT,
  ACR_SINGLE,
  acrFromAmr,
  parseAcrValues,
  requestedAcrLevel,
  satisfiesAcr,
} from "./acr";
import {
  clientRequiresMfa,
  parseClientMfa,
  parseTenantPolicy,
  resolvePolicy,
  tenantMfaReasons,
  validateClientMfa,
  validateMfaPolicyDocument,
} from "./mfa-policy";

describe("política MFA por tenant y rol", () => {
  it("sin política usa el modo por defecto y todos los factores", () => {
    const p = resolvePolicy(parseTenantPolicy(null), "optional", []);
    expect(p).toMatchObject({ mode: "optional", recoveryCountsAsMfa: false });
    expect(p.allowedFactors).toEqual(["totp", "email", "sms", "webauthn"]);
  });

  it("gana el modo más estricto entre el tenant y los roles del usuario", () => {
    const policy = parseTenantPolicy({
      mfa: { mode: "off", roles: { admin: { mode: "required", allowedFactors: ["totp"] } } },
    });
    expect(resolvePolicy(policy, "optional", []).mode).toBe("off");
    const admin = resolvePolicy(policy, "optional", ["viewer", "admin"]);
    expect(admin.mode).toBe("required");
    expect(admin.allowedFactors).toEqual(["totp"]);
  });

  it("ignora lo inválido del JSON y no confunde nombres de rol con propiedades del prototipo", () => {
    const policy = parseTenantPolicy({
      mfa: {
        mode: "siempre",
        allowedFactors: ["totp", "pigeon"],
        roles: { constructor: { mode: "required" } },
      },
    });
    expect(policy.mode).toBeUndefined();
    expect(policy.allowedFactors).toEqual(["totp"]);
    expect(resolvePolicy(policy, "optional", ["toString"]).mode).toBe("optional");
  });

  it("valida el documento antes de escribirlo", () => {
    expect(
      validateMfaPolicyDocument({ mode: "required", roles: { a: { allowedFactors: ["sms"] } } }),
    ).toEqual([]);
    expect(
      validateMfaPolicyDocument({ mode: "x", roles: { a: { allowedFactors: ["fax"] } } }),
    ).toHaveLength(2);
  });
});

describe("política MFA por cliente OAuth", () => {
  const tenant = parseTenantPolicy({ mfa: { mode: "optional", roles: {} } });

  it("sin política de cliente no cambia nada (ausente no aporta)", () => {
    expect(resolvePolicy(tenant, "optional", [], undefined)).toEqual(
      resolvePolicy(tenant, "optional", []),
    );
    expect(parseClientMfa(null)).toBeUndefined();
    expect(parseClientMfa({})).toBeUndefined();
    expect(parseClientMfa({ mode: "siempre", allowedFactors: [] })).toBeUndefined();
  });

  it("un cliente `required` sube un tenant `optional`", () => {
    const client = parseClientMfa({ mode: "required" });
    expect(clientRequiresMfa(client)).toBe(true);
    expect(resolvePolicy(tenant, "optional", [], client).mode).toBe("required");
  });

  it("un cliente `optional` NO baja un tenant o un rol `required`", () => {
    const strict = parseTenantPolicy({
      mfa: { mode: "optional", roles: { admin: { mode: "required" } } },
    });
    const client = parseClientMfa({ mode: "optional" });
    expect(resolvePolicy(strict, "optional", ["admin"], client).mode).toBe("required");
    expect(
      resolvePolicy(parseTenantPolicy({ mfa: { mode: "required" } }), "off", [], client).mode,
    ).toBe("required");
  });

  it("un cliente `off` en la base se ignora: no puede bajar nada", () => {
    expect(parseClientMfa({ mode: "off" })).toBeUndefined();
  });

  it("los factores son la intersección entre tenant, roles y cliente", () => {
    const policy = parseTenantPolicy({
      mfa: {
        allowedFactors: ["totp", "email", "webauthn"],
        roles: { a: { allowedFactors: ["totp", "webauthn"] } },
      },
    });
    const client = parseClientMfa({ allowedFactors: ["webauthn", "sms"] });
    expect(resolvePolicy(policy, "optional", ["a"], client).allowedFactors).toEqual(["webauthn"]);
    expect(resolvePolicy(policy, "optional", [], client).allowedFactors).toEqual(["webauthn"]);
  });

  it("valida con razones cerradas (sin valores)", () => {
    expect(validateClientMfa({ mode: "required", allowedFactors: ["totp"] })).toEqual([]);
    expect(validateClientMfa({ mode: "off" })).toEqual(["mfa.mode"]);
    expect(validateClientMfa({ allowedFactors: [] })).toEqual(["mfa.allowedFactors"]);
    expect(validateClientMfa({ allowedFactors: ["totp", "totp"] })).toEqual(["mfa.allowedFactors"]);
    expect(validateClientMfa({ extra: 1 })).toEqual(["mfa.unknownKey"]);
    expect(validateClientMfa("x")).toEqual(["mfa"]);
    expect(validateClientMfa(null)).toEqual(["mfa"]);
  });

  it("razones cerradas para el documento de tenant, sin nombres de rol", () => {
    expect(tenantMfaReasons({ mode: "required", roles: { admin: { mode: "required" } } })).toEqual(
      [],
    );
    const reasons = tenantMfaReasons({
      mode: "x",
      loginAlerts: "si",
      nope: 1,
      roles: { secretRole: { mode: "y", allowedFactors: ["fax"] } },
    });
    expect(reasons.sort()).toEqual(
      [
        "mfa.loginAlerts",
        "mfa.mode",
        "mfa.roles.allowedFactors",
        "mfa.roles.mode",
        "mfa.unknownKey",
      ].sort(),
    );
    expect(JSON.stringify(reasons)).not.toContain("secretRole");
    expect(tenantMfaReasons(3)).toEqual(["mfa"]);
  });
});

describe("acr y amr", () => {
  it("deriva el acr de los amr cumplidos", () => {
    expect(acrFromAmr(["pwd"])).toBe(ACR_SINGLE);
    expect(acrFromAmr(["pwd", "rec"])).toBe(ACR_SINGLE);
    expect(acrFromAmr(["pwd", "otp", "mfa"])).toBe(ACR_MFA);
    expect(acrFromAmr(["pwd", "hwk", "mfa"])).toBe(ACR_PHISHING_RESISTANT);
  });

  it("compara niveles y trata lo desconocido como insuficiente", () => {
    expect(satisfiesAcr(ACR_PHISHING_RESISTANT, ACR_MFA)).toBe(true);
    expect(satisfiesAcr(ACR_SINGLE, ACR_MFA)).toBe(false);
    expect(satisfiesAcr(undefined, ACR_MFA)).toBe(false);
    expect(satisfiesAcr("otro", ACR_MFA)).toBe(false);
    expect(satisfiesAcr(ACR_MFA, "otro")).toBe(false);
    expect(requestedAcrLevel(parseAcrValues(`${ACR_PHISHING_RESISTANT} ${ACR_MFA} raro`))).toBe(2);
    expect(requestedAcrLevel(parseAcrValues("raro"))).toBe(0);
  });
});
