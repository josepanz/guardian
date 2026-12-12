// APIs públicas (con CSPRNG real) de GAK-1, GEE-1 y GCT-1.
import { describe, expect, it } from "vitest";
import { b64uEncode } from "../src/bytes.js";
import {
  deriveApiKey,
  deriveApiKeySecret,
  generateApiKey,
  importedKeyLookup,
  parseApiKey,
  validateApiKey,
  type ApiKeyRecord,
} from "../src/gak.js";
import { decrypt, encrypt, parseBlobVersion, reencrypt } from "../src/gee.js";
import {
  MemoryRedemptionStore,
  ipHashForIat,
  issueCaptchaToken,
  issueFromRecord,
  redeemCaptchaToken,
  verifyCaptchaToken,
} from "../src/gct.js";
import { KeyRing } from "../src/gkd.js";
import { apiKeySigningKey, webhookSigningKey } from "../src/grs.js";

const ring = (): KeyRing =>
  new KeyRing([
    { version: 1, root: Buffer.alloc(32, 1), state: "verify-only" },
    { version: 2, root: Buffer.alloc(32, 2), state: "active" },
  ]);
const code = (c: string): unknown => expect.objectContaining({ code: c });

describe("GAK-1 API pública", () => {
  const base = { env: "live", tenant: "acme", client: "c1", generation: 1 };

  it("genera con la versión indicada, enmascara toString/toJSON y respeta el prefijo", () => {
    const k = generateApiKey(ring(), { ...base, version: 2, prefix: "acme" });
    expect(k.key.startsWith("acme_live_")).toBe(true);
    expect(k.hint).toBe(k.key.slice(-4));
    for (const out of [String(k), JSON.stringify(k.toJSON())]) expect(out).not.toContain(k.key);
    expect(parseApiKey(k.key, "acme").kid).toBe(k.kid);
    expect(() => parseApiKey(k.key, "gdn")).toThrow(code("PREFIX_MISMATCH"));
  });

  it("deriveApiKey re-emite el mismo kid en la generación siguiente y la rotación valida con gracia", async () => {
    const r = ring();
    const g1 = generateApiKey(r, { ...base, version: 2 });
    const g2 = deriveApiKey(r, { ...base, version: 2, generation: 2 }, g1.kid);
    expect(g2.kid).toBe(g1.kid);
    expect(g2.key).not.toBe(g1.key);
    const rec: ApiKeyRecord = {
      kid: g1.kid,
      env: "live",
      version: 2,
      tenant: "acme",
      client: "c1",
      generation: 2,
      status: "active",
      expiresAt: null,
      graceUntil: 1000,
    };
    const registry = { find: () => rec };
    const opts = { ring: r, registry };
    await expect(validateApiKey({ ...opts, key: g2.key, now: 2000 })).resolves.toMatchObject({
      generation: 2,
    });
    await expect(validateApiKey({ ...opts, key: g1.key, now: 999 })).resolves.toMatchObject({
      generation: 1,
    });
    await expect(validateApiKey({ ...opts, key: g1.key, now: 1000 })).rejects.toThrow(
      code("GENERATION_EXPIRED"),
    );
    expect(() => deriveApiKey(r, { ...base, version: 2 }, "corto")).toThrow(code("BAD_KID"));
    // El secreto recalculado (operación validate, también para verify-only) coincide con el de la key.
    expect(deriveApiKeySecret(r, { ...base, version: 2, generation: 2 }, g1.kid, "live")).toBe(
      g2.key.split("_")[3],
    );
    expect(deriveApiKeySecret(r, { ...base, version: 1 }, g1.kid, "live")).toHaveLength(43);
  });

  it("no emite con versiones verify-only ni con segmentos inválidos", () => {
    expect(() => generateApiKey(ring(), { ...base, version: 1 })).toThrow(
      code("VERSION_NOT_ACTIVE"),
    );
    expect(() => generateApiKey(ring(), { ...base, version: 2, tenant: "" })).toThrow(
      code("INVALID_SEGMENT"),
    );
    expect(() => generateApiKey(ring(), { ...base, version: 2, generation: 0 })).toThrow(
      code("INVALID_GENERATION"),
    );
  });

  it("validateApiKey: gracia, registro ausente, formato y estados", async () => {
    const r = ring();
    const gen1 = generateApiKey(r, { ...base, version: 2 });
    const rec: ApiKeyRecord = {
      kid: gen1.kid,
      env: "live",
      version: 2,
      tenant: "acme",
      client: "c1",
      generation: 2,
      status: "active",
      expiresAt: null,
      graceUntil: 1000,
    };
    const registry = { find: (kid: string) => (kid === gen1.kid ? rec : undefined) };
    await expect(
      validateApiKey({ ring: r, registry, key: gen1.key, now: 999 }),
    ).resolves.toMatchObject({
      generation: 1,
    });
    await expect(
      validateApiKey({ ring: r, registry, key: gen1.key, now: 1000 }),
    ).rejects.toMatchObject({
      code: "GENERATION_EXPIRED",
    });
    const none = { find: () => undefined };
    await expect(
      validateApiKey({ ring: r, registry: none, key: gen1.key, now: 1 }),
    ).rejects.toMatchObject({
      code: "KID_NOT_FOUND",
    });
    await expect(validateApiKey({ ring: r, registry, key: "nope", now: 1 })).rejects.toMatchObject({
      code: "BAD_FORMAT",
    });
    const unknownV = { find: () => ({ ...rec, version: 9 }) };
    await expect(
      validateApiKey({ ring: r, registry: unknownV, key: gen1.key, now: 1 }),
    ).rejects.toMatchObject({ code: "UNKNOWN_VERSION" });
    const inactive = { find: () => ({ ...rec, status: "suspended" }) };
    await expect(
      validateApiKey({ ring: r, registry: inactive, key: gen1.key, now: 1 }),
    ).rejects.toMatchObject({ code: "KEY_INACTIVE" });
  });

  it("modo importado: HMAC con clave, determinista", () => {
    const a = importedKeyLookup(ring(), 2, "credencial-externa").lookup;
    const b = importedKeyLookup(ring(), 2, "credencial-externa").lookup;
    expect(a.equals(b)).toBe(true);
    expect(a).toHaveLength(32);
  });

  it("cliente y servidor derivan la misma clave HMAC desde el secreto", () => {
    const r = ring();
    const k = generateApiKey(r, { ...base, version: 2 });
    const secret = parseApiKey(k.key).secret;
    expect(apiKeySigningKey(secret).equals(apiKeySigningKey(secret))).toBe(true);
    expect(webhookSigningKey(r, 2, "acme", "e1")).toHaveLength(32);
  });
});

describe("GEE-1 API pública", () => {
  it("reencrypt es idempotente y migra a la versión activa", () => {
    const old = new KeyRing([{ version: 1, root: Buffer.alloc(32, 1), state: "active" }]);
    const blob1 = encrypt(old, { context: "t.c", recordId: "r1", plaintext: Buffer.from("hola") });
    expect(parseBlobVersion(blob1)).toBe(1);
    const rotated = ring();
    const blob2 = reencrypt(rotated, { blob: blob1, context: "t.c", recordId: "r1" });
    expect(parseBlobVersion(blob2)).toBe(2);
    expect(reencrypt(rotated, { blob: blob2, context: "t.c", recordId: "r1" })).toBe(blob2);
    expect(decrypt(rotated, { blob: blob2, context: "t.c", recordId: "r1" }).toString()).toBe(
      "hola",
    );
  });

  it("el IV es siempre nuevo y los errores de contexto son específicos", () => {
    const o = { context: "t.c", recordId: "r1", plaintext: Buffer.from("x") };
    expect(encrypt(ring(), o)).not.toBe(encrypt(ring(), o));
    expect(() => encrypt(ring(), { ...o, context: "" })).toThrow(code("INVALID_CONTEXT"));
    expect(() => encrypt(ring(), { ...o, version: 1 })).toThrow(code("VERSION_NOT_ACTIVE"));
    expect(() => parseBlobVersion("gee1.99999999999.a.b")).toThrow(code("BAD_FORMAT"));
  });
});

describe("GCT-1 API pública", () => {
  const payload = {
    v: 2,
    sid: "site-1",
    cid: "c-1",
    kind: "pow",
    lvl: 1,
    act: "login",
    host: "example.com",
    ipH: "",
    iat: 1_700_000_000,
    exp: 1_700_000_300,
  };

  it("emite con ligadura de IP y la verifica; IP distinta o sin ligadura falla", () => {
    const r = ring();
    const ipH = ipHashForIat(r, 2, "203.0.113.7", payload.iat);
    const token = issueCaptchaToken(r, { ...payload, ipH });
    const ok = verifyCaptchaToken(r, {
      token,
      expectedSite: "site-1",
      ip: "203.0.113.7",
      expectedHost: "example.com",
      now: payload.iat,
    });
    expect(ok.cid).toBe("c-1");
    const wrongIp = { token, expectedSite: "site-1", ip: "203.0.113.8", now: payload.iat };
    expect(() => verifyCaptchaToken(r, wrongIp)).toThrow(code("IP_MISMATCH"));
    const unbound = issueCaptchaToken(r, payload);
    expect(() =>
      verifyCaptchaToken(r, {
        token: unbound,
        expectedSite: "site-1",
        ip: "203.0.113.7",
        now: payload.iat,
      }),
    ).toThrow(code("IP_MISMATCH"));
  });

  it("valida TTL y cid al emitir, y rechaza payloads mal formados", () => {
    const r = ring();
    expect(() => issueCaptchaToken(r, { ...payload, exp: payload.iat + 601 })).toThrow(
      code("INVALID_TTL"),
    );
    expect(() => issueCaptchaToken(r, { ...payload, cid: "" })).toThrow(code("BAD_PAYLOAD"));
    expect(() => issueFromRecord(r, { v: "2", sid: "s" })).toThrow(code("BAD_PAYLOAD"));
    expect(() => issueFromRecord(r, { ...payload, extra: 1 })).toThrow(code("BAD_PAYLOAD"));
  });

  it("el canje es de un solo uso incluso con ejecución concurrente", async () => {
    const r = ring();
    const store = new MemoryRedemptionStore(() => payload.iat);
    const token = issueCaptchaToken(r, payload);
    const opts = { token, expectedSite: "site-1", now: payload.iat };
    const results = await Promise.allSettled(
      Array.from({ length: 20 }, () => redeemCaptchaToken(r, store, opts)),
    );
    expect(results.filter((x) => x.status === "fulfilled")).toHaveLength(1);
    for (const x of results) {
      if (x.status === "rejected") expect(x.reason).toMatchObject({ code: "REPLAYED_CID" });
    }
  });

  it("un store caído rechaza (fallo cerrado)", async () => {
    const down = { redeem: () => Promise.reject(new Error("down")) };
    const token = issueCaptchaToken(ring(), payload);
    await expect(
      redeemCaptchaToken(ring(), down, { token, expectedSite: "site-1", now: payload.iat }),
    ).rejects.toMatchObject({ code: "STORE_UNAVAILABLE" });
  });

  it("el store expira entradas vencidas", async () => {
    let now = 0;
    const store = new MemoryRedemptionStore(() => now);
    expect(await store.redeem("a", 10)).toBe(true);
    expect(await store.redeem("a", 10)).toBe(false);
    now = 10;
    expect(await store.redeem("a", 20)).toBe(true);
  });

  it("rechaza tokens corruptos con el código correcto", () => {
    const r = ring();
    const t = issueCaptchaToken(r, payload);
    const [h, p] = t.split(".") as [string, string];
    const o = { expectedSite: "site-1", now: payload.iat };
    const tok = (s: string): string =>
      `gct1.${b64uEncode(Buffer.from(s))}.${b64uEncode(Buffer.alloc(32))}`;
    expect(() => verifyCaptchaToken(r, { ...o, token: `${h}.${p}` })).toThrow(code("BAD_FORMAT"));
    expect(() => verifyCaptchaToken(r, { ...o, token: tok("[1]") })).toThrow(code("BAD_PAYLOAD"));
    expect(() => verifyCaptchaToken(r, { ...o, token: tok('{"v":2,"sid":"a","v":3}') })).toThrow(
      code("BAD_JSON"),
    );
    expect(() => verifyCaptchaToken(r, { ...o, token: tok("{nope") })).toThrow(code("BAD_JSON"));
    expect(() => verifyCaptchaToken(r, { ...o, token: tok('{"v":2.5,"sid":"a"}') })).toThrow(
      code("BAD_PAYLOAD"),
    );
    expect(() => verifyCaptchaToken(r, { ...o, token: tok('{"v":2,"sid":"a"}') })).toThrow(
      code("INVALID_MAC"),
    );
  });
});
