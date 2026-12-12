// OTP, refresh, CSRF/Origin, cookies/CORS, password y utilidades JWT estrictas (API pública).
import { createSign, generateKeyPairSync } from "node:crypto";
import { describe, expect, it } from "vitest";
import { b64uEncode } from "../src/bytes.js";
import { assertOriginAllowlist, corsHeaders, serializeCookie } from "../src/cookies.js";
import { checkOrigin } from "../src/csrf.js";
import { GuardianError } from "../src/errors.js";
import { KeyRing } from "../src/gkd.js";
import { verifyAccessTokenStrict, type PublicJwk } from "../src/jwt.js";
import {
  checkOtp,
  codeFromU32Stream,
  generateOtpCode,
  generateRecoveryCode,
  generateRecoveryCodes,
  hashRecoveryCode,
  hotp,
  otpHash,
  totp,
  validateTotp,
  verifyRecoveryCode,
} from "../src/otp.js";
import { PasswordVerifier, hashPassword, needsRehash, verifyPassword } from "../src/password.js";
import {
  MemoryRefreshStore,
  checkRefreshTokenFormat,
  generateRefreshToken,
  refreshTokenHash,
  rotateRefreshToken,
} from "../src/refresh.js";

const ring = (): KeyRing =>
  new KeyRing([
    { version: 1, root: Buffer.alloc(32, 1), state: "verify-only" },
    { version: 2, root: Buffer.alloc(32, 2), state: "active" },
  ]);
const code = (c: string): unknown => expect.objectContaining({ code: c });

describe("OTP", () => {
  it("genera códigos numéricos y de recuperación con CSPRNG y los verifica con Argon2id", async () => {
    expect(generateOtpCode(8)).toMatch(/^[0-9]{8}$/);
    expect(generateOtpCode()).toMatch(/^[0-9]{6}$/);
    expect(() => generateOtpCode(5)).toThrow(GuardianError);
    const codes = generateRecoveryCodes();
    expect(new Set(codes).size).toBe(10);
    expect(codes.every((c) => /^[0-9A-HJKMNP-TV-Z]{5}-[0-9A-HJKMNP-TV-Z]{5}$/.test(c))).toBe(true);
    const c = generateRecoveryCode();
    const phc = await hashRecoveryCode(c);
    expect(phc.startsWith("$argon2id$v=19$m=19456,t=2,p=1$")).toBe(true);
    expect(await verifyRecoveryCode(phc, c.toLowerCase().replace("-", " "))).toBe(true);
    expect(await verifyRecoveryCode(phc, "AAAAA-AAAAA")).toBe(false);
    expect(await verifyRecoveryCode(phc, "ñ")).toBe(false);
    expect(await verifyRecoveryCode("no-es-phc", c)).toBe(false);
  });

  it("rejection sampling: descarta valores sesgados y valida parámetros", () => {
    expect(codeFromU32Stream(6, [4_294_967_295, 4_294_000_000, 5])).toEqual({
      code: "000005",
      consumed: 3,
    });
    expect(() => codeFromU32Stream(9, [1])).toThrow(GuardianError);
  });

  it("TOTP: ventana, replay y validación de parámetros", () => {
    const secret = Buffer.alloc(20, 1);
    const o = { digits: 6, algorithm: "SHA1" } as const;
    const { code: c, step } = totp(secret, 1_000_000, o);
    expect(validateTotp(secret, { ...o, code: c, now: 1_000_000 + 30 }).step).toBe(step);
    expect(() =>
      validateTotp(secret, { ...o, code: c, now: 1_000_000, lastUsedStep: step }),
    ).toThrowError(code("REPLAYED_STEP"));
    expect(() => validateTotp(secret, { ...o, code: "12", now: 1 })).toThrowError(
      code("INVALID_CODE_FORMAT"),
    );
    expect(() => hotp(secret, -1, o)).toThrowError(code("INVALID_PARAMS"));
    expect(() => hotp(Buffer.alloc(15), 1, o)).toThrowError(code("INVALID_PARAMS"));
    expect(() => hotp(secret, 1, { digits: 7 as 6, algorithm: "SHA1" })).toThrowError(
      code("INVALID_PARAMS"),
    );
    expect(() => totp(secret, 10, { ...o, period: 0 })).toThrowError(code("INVALID_PARAMS"));
  });

  it("OTP por email/SMS: el hash depende del challengeId y se respeta el orden de rechazo", () => {
    const r = ring();
    const h = otpHash(r, 2, "ch-1", "123456");
    expect(otpHash(r, 2, "ch-2", "123456")).not.toBe(h);
    const state = { hash: h, expiresAt: 100, attempts: 4, maxAttempts: 5, consumed: false };
    const o = { ring: r, version: 2, challengeId: "ch-1", state, now: 10, code: "123456" };
    expect(() => checkOtp(o)).not.toThrow();
    expect(() => checkOtp({ ...o, state: { ...state, attempts: 5 } })).toThrowError(
      code("TOO_MANY_ATTEMPTS"),
    );
  });
});

describe("Refresh, Origin, cookies y CORS", () => {
  it("el refresh rota con una sola ganadora cuando hay ejecución concurrente", async () => {
    const r = ring();
    const store = new MemoryRefreshStore();
    const t0 = generateRefreshToken();
    checkRefreshTokenFormat(t0);
    await store.insert(refreshTokenHash(r, 2, t0), { family: "f1", createdAt: 0, lastUsedAt: 0 });
    const rotate = () =>
      rotateRefreshToken({
        ring: r,
        version: 2,
        store,
        token: t0,
        nextToken: generateRefreshToken(),
        now: 10,
        absoluteTtl: 1000,
        idleTtl: 1000,
      });
    const results = await Promise.allSettled(Array.from({ length: 10 }, rotate));
    expect(results.filter((x) => x.status === "fulfilled")).toHaveLength(1);
    expect(await store.isFamilyRevoked("f1")).toBe(true);
    expect(() => checkRefreshTokenFormat("grt1_corto")).toThrowError(code("BAD_FORMAT"));
    expect(() => checkRefreshTokenFormat("xx_" + "A".repeat(43))).toThrowError(code("BAD_FORMAT"));
  });

  it("origin, cookie y cors: casos borde", () => {
    expect(() =>
      checkOrigin({ origin: "null", allowedOrigins: ["https://a.example.com"] }),
    ).toThrowError(code("ORIGIN_DENIED"));
    expect(() => checkOrigin({ allowedOrigins: [], secFetchSite: "same-site" })).toThrowError(
      code("ORIGIN_MISSING"),
    );
    expect(() => checkOrigin({ allowedOrigins: [], secFetchSite: "same-origin" })).not.toThrow();
    expect(serializeCookie({ kind: "refresh", value: "", maxAge: 0 })).toContain("Max-Age=0");
    expect(() => serializeCookie({ kind: "refresh", value: "", maxAge: 5 })).toThrowError(
      code("INVALID_COOKIE_VALUE"),
    );
    expect(() => serializeCookie({ kind: "otra" as "access", value: "a", maxAge: 5 })).toThrowError(
      code("INVALID_PARAMS"),
    );
    expect(() => assertOriginAllowlist(["https://a.example.com/path"])).toThrowError(
      code("BAD_ORIGIN_CONFIG"),
    );
    expect(corsHeaders(undefined, [])).toEqual({ Vary: "Origin" });
    expect(corsHeaders("https://evil.example.org", ["https://a.example.com"])).toEqual({
      Vary: "Origin",
    });
  });
});

describe("Password (Argon2id)", () => {
  it("hash, verify, rehash y señuelo", async () => {
    const phc = await hashPassword("correct horse battery staple");
    expect(phc.startsWith("$argon2id$v=19$m=19456,t=2,p=1$")).toBe(true);
    expect(await verifyPassword(phc, "correct horse battery staple")).toBe(true);
    expect(await verifyPassword(phc, "otra")).toBe(false);
    expect(await verifyPassword("basura", "x")).toBe(false);
    expect(needsRehash(phc)).toBe(false);
    expect(needsRehash(phc.replace("m=19456", "m=4096"))).toBe(true);
    expect(needsRehash("$argon2i$v=19$m=19456,t=2,p=1$a$b")).toBe(true);
    const v = new PasswordVerifier();
    expect(await v.verify(undefined, "x")).toBe(false);
    expect(await v.verify(undefined, "y")).toBe(false);
    expect(await v.verify(phc, "correct horse battery staple")).toBe(true);
  });
});

describe("JWT estricto: RS256 y rechazos de algoritmo", () => {
  it("verifica RS256 y rechaza simétricos, none y formatos rotos", () => {
    const { privateKey, publicKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
    const jwk = { ...publicKey.export({ format: "jwk" }), kid: "rs", alg: "RS256" } as PublicJwk;
    const now = 1_700_000_000;
    const claims = {
      iss: "i",
      sub: "s",
      aud: ["a", "b"],
      exp: now + 60,
      iat: now,
      nbf: now,
      jti: "j",
      tid: "t",
      client_id: "c",
    };
    const enc = (o: unknown): string => b64uEncode(Buffer.from(JSON.stringify(o)));
    const h = enc({ alg: "RS256", kid: "rs", typ: "at+jwt" });
    const p = enc(claims);
    const sig = b64uEncode(createSign("sha256").update(`${h}.${p}`).sign(privateKey));
    const o = { jwks: [jwk], issuer: "i", audience: "b", now };
    expect(verifyAccessTokenStrict({ ...o, token: `${h}.${p}.${sig}` }).sub).toBe("s");
    const zeros = b64uEncode(Buffer.alloc(256));
    expect(() => verifyAccessTokenStrict({ ...o, token: `${h}.${p}.${zeros}` })).toThrowError(
      code("INVALID_SIGNATURE"),
    );
    const hs = enc({ alg: "HS256", kid: "rs", typ: "at+jwt" });
    expect(() => verifyAccessTokenStrict({ ...o, token: `${hs}.${p}.${sig}` })).toThrowError(
      code("ALG_MISMATCH"),
    );
    const sym = { kid: "rs", kty: "oct", alg: "HS256" } as PublicJwk;
    expect(() =>
      verifyAccessTokenStrict({ ...o, jwks: [sym], token: `${hs}.${p}.${sig}` }),
    ).toThrowError(code("ALG_MISMATCH"));
    expect(() => verifyAccessTokenStrict({ ...o, token: "a.b" })).toThrowError(code("BAD_FORMAT"));
    expect(() => verifyAccessTokenStrict({ ...o, token: "!!.b.c" })).toThrowError(
      code("BAD_FORMAT"),
    );
    expect(() => verifyAccessTokenStrict({ ...o, token: `${enc([])}.${p}.${sig}` })).toThrowError(
      code("BAD_FORMAT"),
    );
  });
});
