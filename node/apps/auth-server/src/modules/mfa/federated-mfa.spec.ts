import { decideFederatedMfa } from "./federated-mfa";

describe("decideFederatedMfa", () => {
  it("default seguro: sin confianza explícita el `amr` del IdP se ignora", () => {
    for (const policy of ["require_local_mfa", "", "cualquier-cosa"]) {
      expect(decideFederatedMfa(policy, ["mfa", "hwk", "otp"])).toEqual({
        trusted: false,
        amr: ["fed"],
      });
    }
  });

  it("trust_idp_amr con mfa, hwk u otp: confía y agrega `mfa`", () => {
    expect(decideFederatedMfa("trust_idp_amr", ["otp"])).toEqual({
      trusted: true,
      amr: ["fed", "otp", "mfa"],
    });
    expect(decideFederatedMfa("trust_idp_amr", ["pwd", "hwk"])).toEqual({
      trusted: true,
      amr: ["fed", "hwk", "mfa"],
    });
    expect(decideFederatedMfa("trust_idp_amr", ["mfa", "mfa"])).toEqual({
      trusted: true,
      amr: ["fed", "mfa"],
    });
  });

  it("trust_idp_amr sin un factor fuerte (o con basura) no confía", () => {
    for (const amr of [undefined, null, "mfa", [], ["pwd"], ["sms"], [1, {}], ["MFA"]]) {
      expect(decideFederatedMfa("trust_idp_amr", amr)).toEqual({ trusted: false, amr: ["fed"] });
    }
  });

  it("solo copia valores de la lista cerrada (nada de texto libre ni `pwd`)", () => {
    const decision = decideFederatedMfa("trust_idp_amr", [
      "otp",
      "<script>",
      "pwd",
      "sms",
      "x".repeat(500),
    ]);
    expect(decision.amr).toEqual(["fed", "otp", "sms", "mfa"]);
  });
});
