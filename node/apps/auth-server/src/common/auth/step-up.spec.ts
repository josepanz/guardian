import { ACR_MFA, ACR_PHISHING_RESISTANT, ACR_SINGLE } from "@josepanz/guardian-core";
import { evaluateStepUp, stepUpError } from "./step-up";

const NOW = 10_000;

describe("evaluateStepUp (RFC 9470)", () => {
  it("sin requisitos siempre cumple", () => {
    expect(evaluateStepUp({ acr: undefined, authTime: undefined }, {}, NOW).ok).toBe(true);
  });

  it("acr: cumple con el mismo nivel o uno mayor; un token sin acr no cumple", () => {
    const need = { acr: ACR_MFA };
    expect(evaluateStepUp({ acr: ACR_MFA, authTime: NOW }, need, NOW).ok).toBe(true);
    expect(evaluateStepUp({ acr: ACR_PHISHING_RESISTANT, authTime: NOW }, need, NOW).ok).toBe(true);
    expect(evaluateStepUp({ acr: ACR_SINGLE, authTime: NOW }, need, NOW)).toEqual({
      ok: false,
      acrOk: false,
    });
    expect(evaluateStepUp({ acr: undefined, authTime: NOW }, need, NOW).ok).toBe(false);
  });

  it("max_age: frescura exacta en el borde; sin auth_time no cumple", () => {
    const need = { maxAge: 300 };
    expect(evaluateStepUp({ acr: undefined, authTime: NOW - 300 }, need, NOW).ok).toBe(true);
    expect(evaluateStepUp({ acr: undefined, authTime: NOW - 301 }, need, NOW)).toEqual({
      ok: false,
      acrOk: true,
    });
    expect(evaluateStepUp({ acr: undefined, authTime: undefined }, need, NOW).ok).toBe(false);
  });
});

describe("stepUpError", () => {
  it("arma el desafío con los valores que el cliente debe pedir", () => {
    const err = stepUpError({ acr: ACR_MFA, maxAge: 600 }, false);
    expect(err.reason).toBe("STEP_UP_ACR");
    expect(err.wwwAuthenticate).toBe(
      `Bearer error="insufficient_user_authentication", error_description="A different authentication level or a more recent authentication is required", acr_values="${ACR_MFA}", max_age="600"`,
    );
    expect(stepUpError({ maxAge: 5 }, true).reason).toBe("STEP_UP_STALE");
  });
});
