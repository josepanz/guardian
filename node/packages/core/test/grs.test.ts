// GRS-1 con CSPRNG real: ES256 y Ed25519 (firmas verificadas, no comparadas), stores y carreras.
import { describe, expect, it } from "vitest";
import {
  ed25519PrivateKeyFromSeed,
  ed25519PublicKeyFromRaw,
  p256PrivateKeyFromScalar,
} from "../src/asym.js";
import { b64uEncode } from "../src/bytes.js";
import {
  canonicalQuery,
  parseAuthorization,
  signRequest,
  verifyRequest,
  verifyRequestSignature,
  type GrsRequest,
  type GrsVerifyKey,
} from "../src/grs.js";
import { MemoryNonceStore, RedisNonceStore, type RedisLike } from "../src/nonce-store.js";

const code = (c: string): unknown => expect.objectContaining({ code: c });
const request: GrsRequest = {
  method: "post",
  target: "/v1/items?b=2&a=1",
  headers: [
    ["Host", "api.example.com"],
    ["Content-Type", "application/json"],
  ],
  body: Buffer.from('{"a":1}'),
};
const opts = { request, signedHeaders: ["host", "content-type"], ts: 1_700_000_000 };
const hmacKey = Buffer.alloc(32, 1);
const hmacKeys = (): GrsVerifyKey => ({ alg: "hmac", key: hmacKey });

describe("GRS-1 asimétrico", () => {
  it("firma y verifica con ES256 y Ed25519", async () => {
    const p256 = p256PrivateKeyFromScalar(Buffer.alloc(32, 5));
    const ed = ed25519PrivateKeyFromSeed(Buffer.alloc(32, 6));
    const s1 = signRequest({ ...opts, kid: "es", key: { alg: "es256", privateKey: p256 } });
    const s2 = signRequest({ ...opts, kid: "ed", key: { alg: "ed25519", privateKey: ed } });
    expect(s1.authorization.startsWith("GRS1-ES256 ")).toBe(true);
    const again = signRequest({ ...opts, kid: "es", key: { alg: "es256", privateKey: p256 } });
    expect(again.signature).not.toBe(s1.signature);

    const ec = p256.export({ format: "jwk" });
    const edj = ed.export({ format: "jwk" });
    const edRaw = Buffer.from(String(edj.x), "base64url");
    const keys = (kid: string): GrsVerifyKey | undefined => {
      if (kid === "es") {
        return {
          alg: "es256",
          x: Buffer.from(String(ec.x), "base64url"),
          y: Buffer.from(String(ec.y), "base64url"),
        };
      }
      return kid === "ed" ? { alg: "ed25519", publicKey: edRaw } : undefined;
    };
    const store = new MemoryNonceStore(() => opts.ts);
    const base = { request, keys, now: opts.ts, store };
    await expect(
      verifyRequest({ ...base, authorization: s1.authorization }),
    ).resolves.toMatchObject({
      kid: "es",
    });
    await expect(
      verifyRequest({ ...base, authorization: s2.authorization }),
    ).resolves.toMatchObject({
      kid: "ed",
    });
    await expect(verifyRequest({ ...base, authorization: s2.authorization })).rejects.toMatchObject(
      {
        code: "REPLAYED_NONCE",
      },
    );
    expect(ed25519PublicKeyFromRaw(edRaw).type).toBe("public");

    // clave pública inválida: rechazo, no excepción cruda
    const badEc = (): GrsVerifyKey => ({
      alg: "es256",
      x: Buffer.alloc(32, 1),
      y: Buffer.alloc(32, 1),
    });
    const badEd = (): GrsVerifyKey => ({ alg: "ed25519", publicKey: Buffer.alloc(5) });
    const v = { request, now: opts.ts };
    expect(() =>
      verifyRequestSignature({ ...v, authorization: s1.authorization, keys: badEc }),
    ).toThrow(code("INVALID_SIGNATURE"));
    expect(() =>
      verifyRequestSignature({ ...v, authorization: s2.authorization, keys: badEd }),
    ).toThrow(code("INVALID_SIGNATURE"));
  });
});

describe("GRS-1 verificación", () => {
  it("el esquema debe coincidir con el algoritmo registrado y el kid existir", () => {
    const s = signRequest({ ...opts, kid: "k", key: { alg: "hmac", key: hmacKey } });
    const v = { request, authorization: s.authorization, now: opts.ts };
    expect(() =>
      verifyRequestSignature({
        ...v,
        keys: () => ({ alg: "ed25519", publicKey: Buffer.alloc(32) }),
      }),
    ).toThrow(code("ALG_MISMATCH"));
    expect(() => verifyRequestSignature({ ...v, keys: () => undefined })).toThrow(
      code("UNKNOWN_KID"),
    );
  });

  it("parseAuthorization valida cada parámetro", () => {
    const n = "AAECAwQFBgcICQoLDA0ODw";
    const sig = b64uEncode(Buffer.alloc(32));
    const mk = (over: Record<string, string>): string => {
      const p = { kid: "k", ts: "1", nonce: n, headers: "host", sig, ...over };
      return `GRS1-HMAC-SHA256 ${Object.entries(p)
        .map(([a, b]) => `${a}=${b}`)
        .join(",")}`;
    };
    expect(parseAuthorization(mk({})).kid).toBe("k");
    const cases: [string, string][] = [
      [mk({ kid: "a b" }), "BAD_AUTHORIZATION"],
      [mk({ ts: "01" }), "BAD_TS"],
      [mk({ nonce: "AA" }), "BAD_NONCE"],
      [mk({ nonce: "A" }), "BAD_NONCE"],
      [mk({ headers: "content-type" }), "BAD_SIGNED_HEADERS"],
      [mk({ headers: "host;host" }), "BAD_SIGNED_HEADERS"],
      [mk({ headers: "Host" }), "BAD_SIGNED_HEADERS"],
      [mk({ sig: "AA" }), "BAD_SIGNATURE_FORMAT"],
      [mk({ sig: "!" }), "BAD_SIGNATURE_FORMAT"],
      ["GRS1-HMAC-SHA256", "UNSUPPORTED_SCHEME"],
      ["Bearer x", "UNSUPPORTED_SCHEME"],
      ["GRS1-HMAC-SHA256 kid=k", "BAD_AUTHORIZATION"],
      ["GRS1-HMAC-SHA256 kid", "BAD_AUTHORIZATION"],
      [mk({}) + ",kid=x", "BAD_AUTHORIZATION"],
      [mk({}) + ",extra=x", "BAD_AUTHORIZATION"],
    ];
    for (const [h, c] of cases) expect(() => parseAuthorization(h), h).toThrow(code(c));
  });

  it("firmar valida kid y ts", () => {
    const key = { alg: "hmac", key: Buffer.alloc(32) } as const;
    expect(() => signRequest({ ...opts, kid: "mal kid", key })).toThrow(code("BAD_AUTHORIZATION"));
    expect(() => signRequest({ ...opts, kid: "k", key, ts: -1 })).toThrow(code("BAD_TS"));
  });
});

describe("NonceStore y anti-replay", () => {
  it("MemoryNonceStore expira por TTL", async () => {
    let now = 0;
    const mem = new MemoryNonceStore(() => now);
    expect(await mem.consume("a", 10)).toBe(true);
    expect(await mem.consume("a", 10)).toBe(false);
    now = 10;
    expect(await mem.consume("a", 10)).toBe(true);
  });

  it("RedisNonceStore usa SET NX EX", async () => {
    const calls: unknown[][] = [];
    const seen = new Set<string>();
    const fake: RedisLike = {
      set: (key, value, mode, ttl, nx) => {
        calls.push([key, value, mode, ttl, nx]);
        if (seen.has(key)) return Promise.resolve(null);
        seen.add(key);
        return Promise.resolve("OK");
      },
    };
    const redis = new RedisNonceStore(fake, "p:");
    expect(await redis.consume("k:n", 600)).toBe(true);
    expect(await redis.consume("k:n", 600)).toBe(false);
    expect(calls[0]).toEqual(["p:k:n", "1", "EX", 600, "NX"]);
    expect(await new RedisNonceStore(fake).consume("x", 1.2)).toBe(true);
  });

  it("un store caído da STORE_UNAVAILABLE solo después de validar la firma", async () => {
    const s = signRequest({ ...opts, kid: "k", key: { alg: "hmac", key: hmacKey } });
    const down = { consume: () => Promise.reject(new Error("redis down")) };
    const v = { authorization: s.authorization, keys: hmacKeys, now: opts.ts, store: down };
    await expect(verifyRequest({ ...v, request })).rejects.toMatchObject({
      code: "STORE_UNAVAILABLE",
    });
    const tampered = { ...request, body: Buffer.from("x") };
    await expect(verifyRequest({ ...v, request: tampered })).rejects.toMatchObject({
      code: "INVALID_SIGNATURE",
    });
  });

  it("una firma inválida no consume el nonce; con ejecución concurrente gana una sola", async () => {
    const s = signRequest({ ...opts, kid: "k", key: { alg: "hmac", key: hmacKey } });
    const store = new MemoryNonceStore(() => opts.ts);
    const v = { authorization: s.authorization, keys: hmacKeys, now: opts.ts, store };
    await expect(
      verifyRequest({ ...v, request: { ...request, target: "/otra" } }),
    ).rejects.toMatchObject({
      code: "INVALID_SIGNATURE",
    });
    const results = await Promise.allSettled(
      Array.from({ length: 10 }, () => verifyRequest({ ...v, request })),
    );
    expect(results.filter((r) => r.status === "fulfilled")).toHaveLength(1);
  });
});

describe("canonicalRequest: recorte de OWS en tiempo lineal", () => {
  it("recorta SP y HTAB de los extremos y tolera valores enormes sin retroceso", async () => {
    const { canonicalRequest } = await import("../src/grs.js");
    const pad = " ".repeat(100_000);
    const req: GrsRequest = {
      method: "post",
      target: "/v1/x",
      headers: [
        ["Host", "api.example.com"],
        ["X-Big", `\t${pad}a${pad}b${pad}\t`],
      ],
      body: new Uint8Array(),
    };
    const started = performance.now();
    const canonical = canonicalRequest(req, ["host", "x-big"], "1700000000", "n");
    expect(performance.now() - started).toBeLessThan(500);
    expect(canonical).toContain(`x-big:a${pad}b`);
    expect(canonical).toContain("host:api.example.com");
  });
});

describe("canonicalización de la query con claves repetidas (O-4)", () => {
  it("ordena por clave y conserva el orden de los valores repetidos", () => {
    expect(canonicalQuery("a=2&a=1&a=10")).toBe("a=2&a=1&a=10");
    expect(canonicalQuery("b=1&a=2&b=0&a=1&c=9&b=2")).toBe("a=2&a=1&b=1&b=0&b=2&c=9");
    expect(canonicalQuery("a=1&a=2")).not.toBe(canonicalQuery("a=2&a=1"));
  });

  it("invertir los valores repetidos de un parámetro invalida la firma", () => {
    const base: GrsRequest = {
      method: "GET",
      target: "/v1/items?a=1&a=2&b=0",
      headers: [["Host", "api.example.com"]],
      body: Buffer.alloc(0),
    };
    const signed = signRequest({
      request: base,
      signedHeaders: ["host"],
      ts: 1_700_000_000,
      kid: "wh",
      key: { alg: "hmac", key: hmacKey },
    });
    const check = (target: string): unknown =>
      verifyRequestSignature({
        request: { ...base, target },
        authorization: signed.authorization,
        keys: () => hmacKeys(),
        now: 1_700_000_000,
      });
    expect(check("/v1/items?a=1&a=2&b=0")).toMatchObject({ kid: "wh" });
    expect(check("/v1/items?b=0&a=1&a=2")).toMatchObject({ kid: "wh" }); // otras claves reordenadas
    expect(() => check("/v1/items?a=2&a=1&b=0")).toThrow(code("INVALID_SIGNATURE") as never);
  });
});
