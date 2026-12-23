// Property-tests (fast-check): encode/parse y roundtrips de cada formato, además de los vectores.
import fc from "fast-check";
import { describe, expect, it } from "vitest";
import { b62Encode, b62ToBytes, b64uDecode, b64uEncode, crc32, lp, lpRead } from "../src/bytes.js";
import { generateApiKeyWithKid, parseApiKey, validateApiKey } from "../src/gak.js";
import { decrypt, encrypt } from "../src/gee.js";
import { issueCsrfToken, verifyCsrfToken } from "../src/csrf.js";
import { issueCaptchaToken, verifyCaptchaToken } from "../src/gct.js";
import { checkUse, unwrapKey, wrapKey, type GkbHeader } from "../src/gkb.js";
import { KeyRing } from "../src/gkd.js";
import {
  canonicalPath,
  canonicalQuery,
  signRequest,
  verifyRequestSignature,
  type GrsRequest,
} from "../src/grs.js";
import { parseStrictJson } from "../src/json.js";
import { hotp, totp, validateTotp } from "../src/otp.js";
import { combineShares, parseShare, splitSecret, xorCombine, xorSplit } from "../src/sss.js";

const ROOT = Buffer.alloc(32, 7);
const ring = (): KeyRing =>
  new KeyRing([
    { version: 1, root: ROOT, state: "active" },
    { version: 2, root: Buffer.alloc(32, 9), state: "verify-only" },
  ]);

const bytes = (min: number, max: number): fc.Arbitrary<Uint8Array> =>
  fc.uint8Array({ minLength: min, maxLength: max });
const ident = fc.stringMatching(/^[a-z0-9]{1,12}$/);

describe("encoding", () => {
  it("b64u: encode → decode es la identidad y rechaza formas no canónicas", () => {
    fc.assert(
      fc.property(bytes(0, 64), (b) => {
        const s = b64uEncode(b);
        expect(Buffer.from(b64uDecode(s)).equals(Buffer.from(b))).toBe(true);
        expect(() => b64uDecode(s + "=")).toThrow();
      }),
    );
  });

  it("LP: prefijo uint16 con el largo UTF-8 y lectura inversa", () => {
    fc.assert(
      fc.property(fc.string({ maxLength: 200 }), (s) => {
        const enc = lp(s);
        expect(enc.readUInt16BE(0)).toBe(Buffer.byteLength(s, "utf8"));
        const r = lpRead(enc, 0);
        expect(r.field.toString("utf8")).toBe(Buffer.from(s, "utf8").toString("utf8"));
        expect(r.next).toBe(enc.length);
      }),
    );
  });

  it("b62: largo fijo y roundtrip de 12 bytes (kid)", () => {
    fc.assert(
      fc.property(bytes(12, 12), (b) => {
        const s = b62Encode(b, 17);
        expect(s).toMatch(/^[0-9A-Za-z]{17}$/);
        expect(b62ToBytes(s, 12).equals(Buffer.from(b))).toBe(true);
      }),
    );
  });

  it("CRC32 detecta el cambio de cualquier byte", () => {
    fc.assert(
      fc.property(bytes(1, 64), fc.nat(), fc.integer({ min: 1, max: 255 }), (b, pos, delta) => {
        const mutated = Buffer.from(b);
        const p = pos % b.length;
        mutated[p] = (mutated[p] ?? 0) ^ delta;
        expect(crc32(mutated)).not.toBe(crc32(b));
      }),
    );
  });
});

describe("GAK-1", () => {
  it("generate → parse → validate para entradas arbitrarias", async () => {
    await fc.assert(
      fc.asyncProperty(
        bytes(12, 12),
        ident,
        ident,
        fc.integer({ min: 1, max: 5000 }),
        async (kid, tenant, client, generation) => {
          const r = ring();
          const g = generateApiKeyWithKid(
            r,
            { version: 1, env: "live", tenant, client, generation },
            kid,
          );
          const p = parseApiKey(g.key, "gdn");
          expect(p.kid).toBe(g.kid);
          const res = await validateApiKey({
            ring: r,
            key: g.key,
            now: 1000,
            registry: {
              find: () => ({
                kid: g.kid,
                env: "live",
                version: 1,
                tenant,
                client,
                generation,
                status: "active",
                expiresAt: null,
                graceUntil: null,
              }),
            },
          });
          expect(res.generation).toBe(generation);
          // un solo carácter alterado en el secreto lo descarta el CRC, sin tocar el registro
          const i = g.key.lastIndexOf("_", g.key.lastIndexOf("_") - 1) + 1;
          const flipped = g.key.slice(0, i) + (g.key[i] === "a" ? "b" : "a") + g.key.slice(i + 1);
          expect(() => parseApiKey(flipped)).toThrow(expect.objectContaining({ code: "BAD_CRC" }));
        },
      ),
    );
  });
});

describe("GEE-1", () => {
  it("encrypt → decrypt; otro recordId o contexto falla", () => {
    fc.assert(
      fc.property(bytes(0, 200), ident, ident, (pt, rid, other) => {
        const r = ring();
        const blob = encrypt(r, { context: "t.c", recordId: rid, plaintext: pt });
        expect(
          Buffer.from(decrypt(r, { blob, context: "t.c", recordId: rid })).equals(Buffer.from(pt)),
        ).toBe(true);
        expect(() => decrypt(r, { blob, context: "t.c", recordId: rid + other })).toThrow();
        expect(() => decrypt(r, { blob, context: "t.d", recordId: rid })).toThrow();
      }),
    );
  });
});

describe("GKB-1", () => {
  it("wrap → unwrap preserva clave y header; el enforcement respeta el modo", () => {
    fc.assert(
      fc.property(bytes(32, 32), fc.constantFrom("sign", "verify"), (key, usage) => {
        const header: GkbHeader = {
          alg: "ed25519",
          usage,
          mode: usage === "sign" ? "generate-only" : "verify-only",
          exportability: "none",
          version: 1,
          kid: "k-1",
          notAfter: "",
        };
        const w = unwrapKey(ring(), wrapKey(ring(), header, key));
        expect(
          w.withKey(usage, { now: 1, actor: "t" }, (k) => Buffer.from(k).equals(Buffer.from(key))),
        ).toBe(true);
        const other = usage === "sign" ? "verify" : "sign";
        expect(() => {
          checkUse(header, other, 1);
        }).toThrow(expect.objectContaining({ code: "USAGE_VIOLATION" }));
      }),
    );
  });
});

describe("SSS-1", () => {
  it("split → combine con cualquier subconjunto de al menos k shares", () => {
    const scenario = fc
      .record({
        secret: bytes(16, 48),
        k: fc.integer({ min: 2, max: 6 }),
        extra: fc.integer({ min: 0, max: 4 }),
      })
      .chain((r) =>
        fc.record({
          secret: fc.constant(r.secret),
          k: fc.constant(r.k),
          n: fc.constant(r.k + r.extra),
          pick: fc.shuffledSubarray(
            Array.from({ length: r.k + r.extra }, (_, i) => i),
            { minLength: r.k },
          ),
          few: fc.shuffledSubarray(
            Array.from({ length: r.k + r.extra }, (_, i) => i),
            { maxLength: r.k - 1 },
          ),
        }),
      );
    fc.assert(
      fc.property(scenario, ({ secret, k, n, pick, few }) => {
        const shares = splitSecret(secret, k, n).map((s) => s.share);
        expect(
          combineShares(pick.map((i) => shares[i] ?? "")).secret.equals(Buffer.from(secret)),
        ).toBe(true);
        if (few.length > 0) {
          expect(() => combineShares(few.map((i) => shares[i] ?? ""))).toThrow(
            expect.objectContaining({ code: "INSUFFICIENT_SHARES" }),
          );
        }
        expect(parseShare(shares[0]).k).toBe(k);
      }),
    );
  });

  it("componentes XOR: roundtrip y faltar uno es INSUFFICIENT_COMPONENTS", () => {
    fc.assert(
      fc.property(bytes(16, 64), fc.integer({ min: 2, max: 6 }), (root, n) => {
        const { components, rootKcv } = xorSplit(root, n);
        const all = components.map((c) => c.component);
        const r = xorCombine(all, rootKcv);
        expect(r.root.equals(Buffer.from(root))).toBe(true);
        expect(() => xorCombine(all.slice(1))).toThrow(
          expect.objectContaining({ code: "INSUFFICIENT_COMPONENTS" }),
        );
      }),
    );
  });
});

const segBytes = fc.array(fc.integer({ min: 0, max: 255 }), { minLength: 0, maxLength: 6 });
const pct = (b: number[], upper: boolean): string =>
  b
    .map((c) => {
      const h = c.toString(16).padStart(2, "0");
      return `%${upper ? h.toUpperCase() : h}`;
    })
    .join("");

describe("GRS-1", () => {
  it("canonicalPath y canonicalQuery son idempotentes; la query no depende del orden de claves distintas", () => {
    fc.assert(
      fc.property(
        fc.array(segBytes, { maxLength: 5 }),
        fc.uniqueArray(fc.tuple(segBytes, segBytes), {
          maxLength: 5,
          selector: (p) => JSON.stringify(p[0]),
        }),
        fc.boolean(),
        (segs, pairs, upper) => {
          const path = "/" + segs.map((s) => pct(s, upper)).join("/");
          const c = canonicalPath(path);
          expect(canonicalPath(c)).toBe(c);
          const q = pairs.map(([n, v]) => `${pct(n, upper)}=${pct(v, upper)}`);
          const cq = canonicalQuery(q.join("&"));
          expect(canonicalQuery(cq)).toBe(cq);
          expect(canonicalQuery([...q].reverse().join("&"))).toBe(cq);
        },
      ),
    );
  });

  it("sign → verify con HMAC; alterar el cuerpo invalida la firma", () => {
    fc.assert(
      fc.property(
        bytes(0, 100),
        segBytes,
        fc.integer({ min: 1, max: 2_000_000_000 }),
        (body, seg, ts) => {
          const request: GrsRequest = {
            method: "POST",
            target: `/v1/${pct(seg, true)}?b=2&a=1`,
            headers: [["Host", "api.example.com"]],
            body,
          };
          const key = Buffer.alloc(32, 3);
          const s = signRequest({
            kid: "k1",
            key: { alg: "hmac", key },
            request,
            signedHeaders: ["host"],
            ts,
          });
          const keys = (kid: string) =>
            kid === "k1" ? ({ alg: "hmac", key } as const) : undefined;
          expect(
            verifyRequestSignature({ request, authorization: s.authorization, keys, now: ts }).kid,
          ).toBe("k1");
          const tampered = { ...request, body: Buffer.concat([body, Buffer.from([1])]) };
          expect(() =>
            verifyRequestSignature({
              request: tampered,
              authorization: s.authorization,
              keys,
              now: ts,
            }),
          ).toThrow(expect.objectContaining({ code: "INVALID_SIGNATURE" }));
        },
      ),
    );
  });
});

describe("GCT-1, CSRF y OTP", () => {
  it("GCT-1: issue → verify", () => {
    fc.assert(
      fc.property(
        ident,
        ident,
        fc.integer({ min: 0, max: 9 }),
        fc.integer({ min: 1, max: 600 }),
        (sid, cid, lvl, ttl) => {
          const r = ring();
          const iat = 1_700_000_000;
          const token = issueCaptchaToken(r, {
            v: 1,
            sid,
            cid,
            kind: "pow",
            lvl,
            act: "login",
            host: "example.com",
            ipH: "",
            iat,
            exp: iat + ttl,
          });
          const p = verifyCaptchaToken(r, { token, expectedSite: sid, now: iat });
          expect(p.cid).toBe(cid);
        },
      ),
    );
  });

  it("CSRF: ligado al sid", () => {
    fc.assert(
      fc.property(ident, ident, (sid, other) => {
        const r = ring();
        const t = issueCsrfToken(r, 1, sid);
        verifyCsrfToken(r, [1, 2], t, sid);
        if (other !== sid)
          expect(() => {
            verifyCsrfToken(r, [1, 2], t, other);
          }).toThrow();
      }),
    );
  });

  it("HOTP: largo fijo; TOTP valida dentro de ±1 paso y no fuera", () => {
    fc.assert(
      fc.property(
        bytes(20, 20),
        fc.integer({ min: 100, max: 2_000_000_000 }),
        fc.constantFrom(6, 8),
        (secret, now, digits) => {
          const opts = { digits, algorithm: "SHA1" } as const;
          expect(hotp(secret, now, opts)).toHaveLength(digits);
          const { code, step } = totp(secret, now, opts);
          expect(validateTotp(secret, { ...opts, code, now: now + 30 }).step).toBe(step);
          expect(() =>
            validateTotp(secret, { ...opts, code, now: now + 30 * 3, window: 1 }),
          ).toThrow();
        },
      ),
    );
  });
});

describe("JSON estricto", () => {
  it("coincide con JSON.parse en valores sin claves duplicadas ni flotantes", () => {
    const leaf = fc.oneof(fc.integer(), fc.string(), fc.boolean(), fc.constant(null));
    fc.assert(
      fc.property(fc.oneof(leaf, fc.array(leaf), fc.dictionary(fc.string(), leaf)), (v) => {
        const text = JSON.stringify(v);
        expect(JSON.stringify(parseStrictJson(text))).toBe(text);
      }),
    );
  });
});
