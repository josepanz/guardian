// GCT-1 con el campo opcional `cdata`: viaja firmado, va al final y los tokens sin él no cambian.
import { describe, expect, it } from "vitest";
import { issueCaptchaToken, verifyCaptchaToken, type CaptchaPayload } from "../src/gct.js";
import { KeyRing } from "../src/gkd.js";

const ring = KeyRing.fromRootHex("11".repeat(32), { "1": "active" });
const base: CaptchaPayload = {
  v: 1,
  sid: "sitio",
  cid: "c1",
  kind: "pow",
  lvl: 0,
  act: "login",
  host: "app.example.com",
  ipH: "",
  iat: 1000,
  exp: 1300,
};
const read = (token: string): CaptchaPayload =>
  verifyCaptchaToken(ring, { token, expectedSite: "sitio", now: 1100 });
const json = (token: string): string =>
  Buffer.from(token.split(".")[1] ?? "", "base64url").toString("utf8");

describe("GCT-1 cdata", () => {
  it("sin cdata el payload tiene las 10 claves de siempre", () => {
    const token = issueCaptchaToken(ring, base);
    expect(json(token)).not.toContain("cdata");
    expect(read(token)).toEqual(base);
  });

  it("con cdata se firma al final y se recupera al verificar", () => {
    const token = issueCaptchaToken(ring, { ...base, cdata: "pedido-42" });
    expect(json(token).endsWith(',"cdata":"pedido-42"}')).toBe(true);
    expect(read(token).cdata).toBe("pedido-42");
  });

  it("rechaza un cdata vacío o demasiado largo", () => {
    for (const cdata of ["", "a".repeat(256)]) {
      expect(() => issueCaptchaToken(ring, { ...base, cdata })).toThrow();
    }
  });
});
