import {
  ACR_MFA,
  ACR_PHISHING_RESISTANT,
  ACR_SINGLE,
  acrFromAmr,
  parseAcrValues,
  requestedAcrLevel,
  satisfiesAcr,
} from "./acr";
import { parseTenantPolicy, resolvePolicy, validateMfaPolicyDocument } from "./mfa-policy";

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
