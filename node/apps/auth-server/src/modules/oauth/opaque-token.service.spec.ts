import { buildHarness } from "../../../test/support/harness";
import { OpaqueTokenService } from "./opaque-token.service";

describe("OpaqueTokenService", () => {
  it("guarda solo un HMAC por tipo: el mismo valor no sirve en otro dominio", async () => {
    const h = await buildHarness();
    const svc = new OpaqueTokenService(h.keys);
    const token = svc.generate();
    expect(token).toMatch(/^[A-Za-z0-9_-]{43}$/);
    const a = svc.hashForStorage("code", token);
    const b = svc.hashForStorage("interaction", token);
    expect(a.hash).not.toBe(b.hash);
    expect(a.hash).not.toContain(token);
    expect(svc.candidates("code", token).map((c) => c.hash)).toContain(a.hash);
    expect(svc.candidates("code", token).map((c) => c.hash)).not.toContain(b.hash);
  });

  it("con una master key verify-only el valor sigue encontrándose y las retiradas no cuentan", async () => {
    const h = await buildHarness({
      GUARDIAN_ROOT_V1: "11".repeat(32),
      GUARDIAN_ROOT_V2: "22".repeat(32),
      GUARDIAN_ROOT_V3: "33".repeat(32),
      GUARDIAN_ROOT_STATES: "1:retired,2:verify-only,3:active",
    });
    const svc = new OpaqueTokenService(h.keys);
    const token = svc.generate();
    expect(svc.candidates("par", token).map((c) => c.version)).toEqual([2, 3]);
    expect(svc.hashForStorage("par", token).version).toBe(3);
  });
});
