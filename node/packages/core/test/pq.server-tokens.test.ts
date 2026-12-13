// Tokens emitidos por el auth-server (access e ID token de un cliente classic, hybrid y pq),
// verificados por el core Node: fixture `spec/vectors/pq/cross/auth-server.json` que escribe el e2e
// `token-profiles` del servidor (GUARDIAN_WRITE_CROSS=1) y que el core Java también verifica.
// Cubre la regla de fallo cerrado: pq exige el verificador PQ y hybrid exige las dos firmas.
import { readFileSync } from "node:fs";
import { createServer, type Server } from "node:http";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import {
  createRemoteProfileVerifier,
  jwksVerifyKeys,
  verifyTokenProfile,
  type ProfileJwk,
} from "../src/jwt-profile.js";
import { verifyJws } from "../src/jws-hybrid.js";
import { verifyAccessTokenStrict, type PublicJwk } from "../src/jwt.js";
import { arr, rec, str } from "./support/vectors.js";

const FIXTURE = resolve(
  dirname(fileURLToPath(import.meta.url)),
  "../../../../spec/vectors/pq/cross/auth-server.json",
);
const fx = rec(JSON.parse(readFileSync(FIXTURE, "utf8")), "fixture");
const issuer = str(fx.issuer, "issuer");
const audience = str(fx.audience, "audience");
const now = Number(fx.now);
const keys = arr(rec(fx.jwks, "jwks").keys, "keys") as unknown as ProfileJwk[];
const tokens = arr(fx.tokens, "tokens").map((t) => rec(t, "token"));
const byProfile = (p: string): Record<string, unknown> => {
  const t = tokens.find((x) => x.profile === p);
  if (t === undefined) throw new Error(`falta el token ${p}`);
  return t;
};
const opts = { jwks: keys, issuer, audience, now };

describe("tokens del auth-server verificados por el core Node", () => {
  it("cada token se verifica con el perfil de su cliente, access e ID token", () => {
    const expected: Record<string, string[]> = {
      classic: ["ES256"],
      hybrid: ["ES256", "ML-DSA-65"],
      pq: ["ML-DSA-65"],
    };
    for (const t of tokens) {
      const profile = str(t.profile, "profile");
      const at = verifyTokenProfile({ ...opts, token: str(t.access_token, "at"), profile });
      expect(at.algorithms).toEqual(expected[profile]);
      expect(at.claims.client_id).toBe(t.client_id);
      // el ID token no lleva nbf ni jti: se verifica la firma bajo el perfil (los claims los valida
      // el cliente OIDC)
      const id = verifyJws({
        token: str(t.id_token, "id"),
        profile,
        keys: jwksVerifyKeys(keys),
      });
      expect(id.algorithms).toEqual(expected[profile]);
    }
  });

  it("hybrid lo acepta un verificador clásico (ignora pqs) y el estricto clásico del core", () => {
    const token = str(byProfile("hybrid").access_token, "at");
    expect(verifyTokenProfile({ ...opts, token, profile: "classic" }).algorithms).toEqual([
      "ES256",
    ]);
    expect(
      verifyAccessTokenStrict({ ...opts, jwks: keys as unknown as PublicJwk[], token }).sub,
    ).toBe(verifyTokenProfile({ ...opts, token, profile: "hybrid" }).sub);
  });

  it("fallo cerrado: classic no pasa por hybrid ni pq, y pq no pasa por classic", () => {
    const classic = str(byProfile("classic").access_token, "at");
    const pq = str(byProfile("pq").access_token, "at");
    for (const profile of ["hybrid", "pq"]) {
      expect(() => verifyTokenProfile({ ...opts, token: classic, profile })).toThrow(
        expect.objectContaining({ code: "PQ_SIGNATURE_MISSING" }) as Error,
      );
    }
    expect(() => verifyTokenProfile({ ...opts, token: pq, profile: "classic" })).toThrow(
      expect.objectContaining({ code: "CLASSIC_SIGNATURE_MISSING" }) as Error,
    );
    expect(() => verifyTokenProfile({ ...opts, token: pq, profile: "hybrid" })).toThrow(
      expect.objectContaining({ code: "CLASSIC_SIGNATURE_MISSING" }) as Error,
    );
  });

  it("rechaza vencido, audiencia ajena y una firma alterada", () => {
    const token = str(byProfile("hybrid").access_token, "at");
    expect(() =>
      verifyTokenProfile({ ...opts, token, profile: "hybrid", now: now + 100_000 }),
    ).toThrow(expect.objectContaining({ code: "EXPIRED" }) as Error);
    expect(() =>
      verifyTokenProfile({
        ...opts,
        token,
        profile: "hybrid",
        audience: "https://otra.example.com",
      }),
    ).toThrow(expect.objectContaining({ code: "BAD_AUDIENCE" }) as Error);
    const flipped = `${token.slice(0, -4)}${token.endsWith("AAAA") ? "BBBB" : "AAAA"}`;
    expect(() => verifyTokenProfile({ ...opts, token: flipped, profile: "hybrid" })).toThrow();
    const pqTok = str(byProfile("pq").access_token, "at");
    const mid = Math.floor(pqTok.length / 2);
    const bad = `${pqTok.slice(0, mid)}${pqTok[mid] === "A" ? "B" : "A"}${pqTok.slice(mid + 1)}`;
    expect(() => verifyTokenProfile({ ...opts, token: bad, profile: "pq" })).toThrow();
  });
});

describe("verificador remoto por perfil (JWKS con claves AKP)", () => {
  let server: Server;
  let uri = "";
  let served: unknown = { keys };
  let hits = 0;

  beforeAll(async () => {
    server = createServer((_req, res) => {
      hits += 1;
      res.setHeader("content-type", "application/json");
      res.end(JSON.stringify(served));
    });
    await new Promise<void>((ok) => server.listen(0, "127.0.0.1", ok));
    const addr = server.address();
    uri = `http://127.0.0.1:${typeof addr === "object" && addr !== null ? String(addr.port) : "0"}/jwks`;
  });
  afterAll(() => {
    server.close();
  });

  const make = (profile: "hybrid" | "pq", clock = () => now * 1000) =>
    createRemoteProfileVerifier({
      jwksUri: uri,
      issuer,
      audience,
      profile,
      allowInsecureHttp: true,
      clock,
    });

  it("verifica hybrid y pq contra la JWKS remota y cachea (una sola descarga)", async () => {
    const before = hits;
    const hybrid = make("hybrid");
    const out = await hybrid(str(byProfile("hybrid").access_token, "at"));
    expect(out.algorithms).toEqual(["ES256", "ML-DSA-65"]);
    await hybrid(str(byProfile("hybrid").access_token, "at"));
    expect(hits - before).toBe(1);
    expect((await make("pq")(str(byProfile("pq").access_token, "at"))).algorithms).toEqual([
      "ML-DSA-65",
    ]);
  });

  it("fallo cerrado: perfil que el token no cumple, https obligatorio y JWKS caída", async () => {
    await expect(
      make("hybrid")(str(byProfile("classic").access_token, "at")),
    ).rejects.toMatchObject({
      code: "PQ_SIGNATURE_MISSING",
    });
    expect(() =>
      createRemoteProfileVerifier({
        jwksUri: "http://example.com/jwks",
        issuer,
        audience,
        profile: "pq",
      }),
    ).toThrow(expect.objectContaining({ code: "INSECURE_JWKS_URI" }) as Error);
    served = "no es una jwks";
    const cold = make("pq");
    await expect(cold(str(byProfile("pq").access_token, "at"))).rejects.toMatchObject({
      code: "JWKS_UNAVAILABLE",
    });
    served = { keys };
  });
});
