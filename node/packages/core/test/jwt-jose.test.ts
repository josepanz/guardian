// Utilidades JWT sobre jose: firma ES256 y verificación con JWKS remota (servidor HTTP local).
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { generateKeyPairSync, type KeyObject } from "node:crypto";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { GuardianError } from "../src/errors.js";
import {
  createRemoteJwksVerifier,
  signAccessToken,
  verifyAccessTokenStrict,
  type PublicJwk,
} from "../src/jwt.js";

const code = (c: string): unknown => expect.objectContaining({ code: c });
const now = Math.floor(Date.now() / 1000);

function pair(): { privateKey: KeyObject; jwk: PublicJwk } {
  const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
  return {
    privateKey,
    jwk: { ...publicKey.export({ format: "jwk" }), kid: "k1", alg: "ES256" } as PublicJwk,
  };
}

const keys = pair();
const base = {
  privateKey: keys.privateKey,
  kid: "k1",
  issuer: "https://auth.example.com",
  audience: "api://orders",
  subject: "user-1",
  tenantId: "t1",
  clientId: "c1",
  ttlSeconds: 600,
};

let server: Server;
let url = "";
let hits = 0;
let serveJwks: PublicJwk[] = [keys.jwk];

beforeAll(async () => {
  server = createServer((_req, res) => {
    hits++;
    res.setHeader("content-type", "application/json");
    res.end(JSON.stringify({ keys: serveJwks }));
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  url = `http://127.0.0.1:${(server.address() as AddressInfo).port}/jwks.json`;
});
afterAll(() => {
  server.close();
});

describe("signAccessToken", () => {
  it("emite un at+jwt ES256 que verifica el verificador estricto", async () => {
    const token = await signAccessToken({
      ...base,
      now,
      extraClaims: { scope: "orders:read", tid: "x" },
    });
    const v = verifyAccessTokenStrict({
      token,
      jwks: [keys.jwk],
      issuer: base.issuer,
      audience: base.audience,
      now,
    });
    expect(v.sub).toBe("user-1");
    expect(v.claims["tid"]).toBe("t1"); // los claims extra no pisan los estándar
    expect(v.claims["scope"]).toBe("orders:read");
  });

  it("exige TTL de 5 a 15 minutos", async () => {
    await expect(signAccessToken({ ...base, ttlSeconds: 299, now })).rejects.toMatchObject({
      code: "INVALID_TTL",
    });
    await expect(signAccessToken({ ...base, ttlSeconds: 901, now })).rejects.toMatchObject({
      code: "INVALID_TTL",
    });
  });
});

describe("createRemoteJwksVerifier", () => {
  const opts = {
    jwksUri: "",
    issuer: base.issuer,
    audience: base.audience,
    allowInsecureHttp: true,
  };

  it("verifica con la JWKS remota y la cachea", async () => {
    const verify = createRemoteJwksVerifier({ ...opts, jwksUri: url });
    const t1 = await signAccessToken({ ...base, now });
    const t2 = await signAccessToken({ ...base, now });
    const before = hits;
    expect((await verify(t1)).sub).toBe("user-1");
    expect((await verify(t2)).jti).toBeTypeOf("string");
    expect(hits - before).toBe(1);
  });

  it("rechaza (fallo cerrado) audiencia, expiración, kid y firma incorrectos", async () => {
    const verify = createRemoteJwksVerifier({ ...opts, jwksUri: url });
    const wrongAud = await signAccessToken({ ...base, audience: "otra", now });
    await expect(verify(wrongAud)).rejects.toMatchObject({ code: "INVALID_TOKEN" });
    const expired = await signAccessToken({ ...base, now: now - 10_000 });
    await expect(verify(expired)).rejects.toMatchObject({ code: "EXPIRED" });
    const other = pair();
    const forged = await signAccessToken({ ...base, privateKey: other.privateKey, now });
    await expect(verify(forged)).rejects.toMatchObject({ code: "INVALID_SIGNATURE" });
    const unknownKid = await signAccessToken({ ...base, kid: "desconocido", now });
    await expect(verify(unknownKid)).rejects.toMatchObject({ code: "UNKNOWN_KID" });
    await expect(verify("basura")).rejects.toBeInstanceOf(GuardianError);
  });

  it("rechaza URIs inseguras y algoritmos no soportados", () => {
    expect(() =>
      createRemoteJwksVerifier({ ...opts, jwksUri: url, allowInsecureHttp: false }),
    ).toThrowError(code("INSECURE_JWKS_URI"));
    expect(() =>
      createRemoteJwksVerifier({ ...opts, jwksUri: url, algorithms: ["HS256"] }),
    ).toThrowError(code("UNSUPPORTED_ALG"));
    expect(() =>
      createRemoteJwksVerifier({ ...opts, jwksUri: "ftp://x.example.com/j" }),
    ).toThrowError(code("INSECURE_JWKS_URI"));
  });

  it("con la JWKS inaccesible o vacía rechaza todo", async () => {
    const dead = createRemoteJwksVerifier({
      ...opts,
      jwksUri: "http://127.0.0.1:9/jwks.json",
      timeoutMs: 500,
    });
    const token = await signAccessToken({ ...base, now });
    await expect(dead(token)).rejects.toBeInstanceOf(GuardianError);
    serveJwks = [];
    const empty = createRemoteJwksVerifier({ ...opts, jwksUri: url, cooldownMs: 0 });
    await expect(empty(token)).rejects.toBeInstanceOf(GuardianError);
    serveJwks = [keys.jwk];
  });
});
