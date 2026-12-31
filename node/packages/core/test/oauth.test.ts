// PKCE (vector de RFC 7636 apéndice B), secreto de cliente gcs1_, verificación genérica de JWT y DPoP.
import { generateKeyPairSync, createPublicKey, sign, type KeyObject } from "node:crypto";
import { describe, expect, it } from "vitest";
import { b64uEncode } from "../src/bytes.js";
import { createDpopSigner, verifyDpopProof } from "../src/dpop.js";
import { KeyRing } from "../src/gkd.js";
import {
  clientSecretHash,
  clientSecretMatches,
  generateClientSecret,
  isClientSecretFormat,
  pkceS256Challenge,
  pkceS256Verify,
  randomToken,
  randomUuid,
  sha256B64u,
  signJwt,
  verifyJwtWithJwks,
} from "../src/oauth.js";
import type { PublicJwk } from "../src/jwt.js";

const code = (c: string): unknown => expect.objectContaining({ code: c });
const ring = KeyRing.fromRootHex("11".repeat(32), { "1": "active", "2": "verify-only" });
const now = 1_800_000_000;

describe("PKCE S256", () => {
  const verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
  const challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
  it("reproduce el vector de RFC 7636 apéndice B", () => {
    expect(pkceS256Challenge(verifier)).toBe(challenge);
    expect(pkceS256Verify(verifier, challenge)).toBe(true);
  });
  it("rechaza verifier corto, challenge ajeno y formato inválido", () => {
    expect(() => pkceS256Challenge("corto")).toThrow(code("INVALID_CODE_VERIFIER"));
    expect(pkceS256Verify(`${verifier}x`, challenge)).toBe(false);
    expect(pkceS256Verify(verifier, "no-valido")).toBe(false);
  });
  it("sha256B64u y randomToken", () => {
    expect(sha256B64u("abc")).toBe("ungWv48Bz-pBQUDeXa4iI7ADYaOWF3qctBD_YfIAFa0");
    expect(randomToken()).not.toBe(randomToken());
    expect(randomUuid()).toMatch(
      /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/,
    );
    expect(() => randomToken(4)).toThrow(code("INVALID_PARAMS"));
  });
});

describe("secreto de cliente gcs1_", () => {
  it("genera, valida formato y compara el hash con clave en tiempo constante", () => {
    const s = generateClientSecret();
    expect(s).toMatch(/^gcs1_[A-Za-z0-9_-]{43}$/);
    expect(isClientSecretFormat(s)).toBe(true);
    expect(isClientSecretFormat("gcs1_corto")).toBe(false);
    const h = clientSecretHash(ring, 1, s, "issue");
    expect(h).not.toContain(s);
    expect(clientSecretMatches(ring, 1, s, h)).toBe(true);
    expect(clientSecretMatches(ring, 1, generateClientSecret(), h)).toBe(false);
    expect(clientSecretMatches(ring, 2, s, h)).toBe(false);
  });
});

function ec(): { privateKey: KeyObject; jwk: PublicJwk } {
  const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
  return {
    privateKey,
    jwk: { ...publicKey.export({ format: "jwk" }), kid: "k1", alg: "ES256" } as PublicJwk,
  };
}

describe("createDpopSigner", () => {
  it("firma pruebas que el verificador acepta, con nonce y ath, y jti distinto cada vez", async () => {
    const signer = createDpopSigner({ now: () => now });
    const url = "https://auth.example.com/oauth2/token";
    const p1 = await signer.proof({ htm: "POST", htu: url, nonce: "n-1" });
    const p2 = await signer.proof({ htm: "POST", htu: url });
    const v1 = verifyDpopProof({ proof: p1, method: "POST", url, now });
    expect(v1.jkt).toBe(signer.jkt);
    expect(v1.jti).not.toBe(verifyDpopProof({ proof: p2, method: "POST", url, now }).jti);
    const payload = JSON.parse(
      Buffer.from(p1.split(".")[1] ?? "", "base64url").toString("utf8"),
    ) as Record<string, unknown>;
    expect(payload.nonce).toBe("n-1");
    const at = "token-de-prueba";
    const api = "https://api.example.com/datos";
    const p3 = await signer.proof({ htm: "GET", htu: api, ath: sha256B64u(at) });
    expect(verifyDpopProof({ proof: p3, method: "GET", url: api, now, accessToken: at }).jkt).toBe(
      signer.jkt,
    );
  });

  it("solo acepta claves privadas P-256", () => {
    const rsa = generateKeyPairSync("rsa", { modulusLength: 2048 }).privateKey;
    expect(() => createDpopSigner({ privateKey: rsa })).toThrow(code("DPOP_KEY_NOT_P256"));
    const p384 = generateKeyPairSync("ec", { namedCurve: "P-384" }).privateKey;
    expect(() => createDpopSigner({ privateKey: p384 })).toThrow(code("DPOP_KEY_NOT_P256"));
    const ec = generateKeyPairSync("ec", { namedCurve: "P-256" }).privateKey;
    expect(createDpopSigner({ privateKey: ec }).jkt).toMatch(/^[A-Za-z0-9_-]{43}$/);
  });
});

describe("verifyJwtWithJwks", () => {
  const k = ec();
  it("verifica una firma válida y rechaza alg none, kid desconocido y firma alterada", async () => {
    const token = await signJwt({
      privateKey: k.privateKey,
      alg: "ES256",
      kid: "k1",
      typ: "JWT",
      claims: { iss: "x", sub: "y" },
    });
    expect(verifyJwtWithJwks(token, [k.jwk], { algorithms: ["ES256"] }).payload.iss).toBe("x");
    expect(() =>
      verifyJwtWithJwks(token, [{ ...k.jwk, kid: "otro" }], { algorithms: ["ES256"] }),
    ).toThrow(code("UNKNOWN_KID"));
    expect(() => verifyJwtWithJwks(token, [k.jwk], { algorithms: ["RS256"] })).toThrow(
      code("ALG_MISMATCH"),
    );
    const [h, p, s] = token.split(".");
    const none = `${b64uEncode(Buffer.from('{"alg":"none","kid":"k1"}'))}.${p ?? ""}.`;
    expect(() => verifyJwtWithJwks(none, [k.jwk], { algorithms: ["ES256"] })).toThrow();
    expect(() =>
      verifyJwtWithJwks(`${h ?? ""}.${p ?? ""}.${(s ?? "").slice(2)}AA`, [k.jwk], {
        algorithms: ["ES256"],
      }),
    ).toThrow(code("INVALID_SIGNATURE"));
    expect(() =>
      verifyJwtWithJwks(token, [k.jwk], { algorithms: ["ES256"], typ: "at+jwt" }),
    ).toThrow(code("BAD_TYP"));
  });
});

describe("DPoP", () => {
  const k = ec();
  const pub = createPublicKey(k.privateKey).export({ format: "jwk" });
  function proof(claims: Record<string, unknown>, typ = "dpop+jwt"): string {
    const h = b64uEncode(Buffer.from(JSON.stringify({ typ, alg: "ES256", jwk: pub })));
    const p = b64uEncode(Buffer.from(JSON.stringify(claims)));
    const sig = sign("sha256", Buffer.from(`${h}.${p}`), {
      key: k.privateKey,
      dsaEncoding: "ieee-p1363",
    });
    return `${h}.${p}.${b64uEncode(sig)}`;
  }
  const base = { htm: "POST", htu: "https://auth.example.com/oauth2/token", iat: now, jti: "j1" };
  const opts = { method: "POST", url: "https://auth.example.com/oauth2/token?x=1", now };

  it("acepta una prueba válida y entrega el jkt", () => {
    const v = verifyDpopProof({ ...opts, proof: proof(base) });
    expect(v.jti).toBe("j1");
    expect(v.jkt).toMatch(/^[A-Za-z0-9_-]{43}$/);
  });
  it("valida ath con el access token", () => {
    const at = "token-de-prueba";
    const ok = proof({
      ...base,
      htm: "GET",
      htu: "https://auth.example.com/userinfo",
      ath: sha256B64u(at),
    });
    const o = { method: "GET", url: "https://auth.example.com/userinfo", now };
    expect(verifyDpopProof({ ...o, proof: ok, accessToken: at }).jkt).toBeDefined();
    expect(() => verifyDpopProof({ ...o, proof: ok, accessToken: "otro" })).toThrow(
      code("DPOP_BAD_ATH"),
    );
  });
  it("rechaza typ, htm, htu, iat viejo y JWK con parte privada", () => {
    expect(() => verifyDpopProof({ ...opts, proof: proof(base, "JWT") })).toThrow(
      code("DPOP_BAD_TYP"),
    );
    expect(() => verifyDpopProof({ ...opts, proof: proof({ ...base, htm: "GET" }) })).toThrow(
      code("DPOP_BAD_HTM"),
    );
    expect(() =>
      verifyDpopProof({
        ...opts,
        proof: proof({ ...base, htu: "https://evil.example.com/oauth2/token" }),
      }),
    ).toThrow(code("DPOP_BAD_HTU"));
    expect(() => verifyDpopProof({ ...opts, proof: proof({ ...base, iat: now - 600 }) })).toThrow(
      code("DPOP_STALE"),
    );
    expect(() => verifyDpopProof({ ...opts, proof: "a.b" })).toThrow(code("DPOP_BAD_FORMAT"));
    const priv = k.privateKey.export({ format: "jwk" });
    const h = b64uEncode(Buffer.from(JSON.stringify({ typ: "dpop+jwt", alg: "ES256", jwk: priv })));
    const p = b64uEncode(Buffer.from(JSON.stringify(base)));
    expect(() => verifyDpopProof({ ...opts, proof: `${h}.${p}.AA` })).toThrow(code("DPOP_BAD_JWK"));
  });
});
