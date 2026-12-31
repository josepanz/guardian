// Claims `att` y `att_verdict` del grant de atestación de app, leídos con tipos desde el principal.
import { generateKeyPairSync } from "node:crypto";
import { describe, expect, it } from "vitest";
import { principalAttestation, principalFromClaims } from "../src/access/claims.js";
import { signAccessToken } from "../src/jwt.js";

const of = (extra: Record<string, unknown>) =>
  principalAttestation(
    principalFromClaims("jwt", { sub: "app", client_id: "app", amr: ["attest"], ...extra }),
  );

describe("principalAttestation", () => {
  it("devuelve plataforma y veredicto", () => {
    expect(of({ att: "android", att_verdict: "pass" })).toEqual({
      platform: "android",
      verdict: "pass",
    });
    expect(of({ att: "ios", att_verdict: "fail" })).toEqual({ platform: "ios", verdict: "fail" });
  });

  it("sin `attest` en amr o con valores desconocidos: undefined", () => {
    expect(of({ att: "android", att_verdict: "pass", amr: ["pwd"] })).toBeUndefined();
    expect(of({ att: "windows", att_verdict: "pass" })).toBeUndefined();
    expect(of({ att: "ios", att_verdict: "ok" })).toBeUndefined();
    expect(of({})).toBeUndefined();
  });
});

describe("signAccessToken con TTL corto", () => {
  const { privateKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const sign = (ttlSeconds: number, minTtlSeconds?: number) =>
    signAccessToken({
      privateKey,
      kid: "k1",
      issuer: "https://auth.example.com",
      audience: "https://api.example.com",
      subject: "app",
      tenantId: "t1",
      clientId: "app",
      ttlSeconds,
      now: 1_800_000_000,
      ...(minTtlSeconds === undefined ? {} : { minTtlSeconds }),
    });

  it("el mínimo sigue en 300 salvo que se baje explícitamente, nunca por debajo de 60", async () => {
    await expect(sign(299)).rejects.toThrow("INVALID_TTL");
    await expect(sign(60, 60)).resolves.toMatch(/\./);
    await expect(sign(59, 1)).rejects.toThrow("INVALID_TTL");
  });
});
