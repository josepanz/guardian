import { generateKeyPairSync, type KeyObject } from "node:crypto";
import { describe, expect, it } from "vitest";
import { b64uEncode } from "../src/bytes.js";
import {
  allowedKemIds,
  gheGenerateKeyPair,
  gheKemId,
  gheOpen,
  ghePublicKey,
  gheSeal,
} from "../src/ghe.js";
import { signRequest, verifyRequestSignature, type GrsRequest } from "../src/grs.js";
import {
  signJwsCompact,
  signJwsCompactPqs,
  signJwsJson,
  verifyJws,
  type JwsVerifyKey,
} from "../src/jws-hybrid.js";
import {
  MLDSA65_PUBLIC_KEY_LEN,
  MLDSA65_SIGNATURE_LEN,
  akpJwkFromSeed,
  importAkpJwk,
  mldsa65GenerateSeed,
  mldsa65KeyPairFromSeed,
  mldsa65Sign,
  mldsa65SignDeterministic,
  mldsa65Verify,
} from "../src/mldsa.js";
import { mlkemEncaps, mlkemDecaps, mlkemKeygen } from "../src/mlkem.js";
import { detectNativePq } from "../src/pq-backend.js";
import {
  PROFILE_REGISTRY,
  isPqProfile,
  profileSpec,
  resolveProfile,
  validatePolicy,
} from "../src/pq-profiles.js";
import {
  slhdsa128sKeygen,
  slhdsa128sSign,
  slhdsa128sSignWith,
  slhdsa128sVerify,
} from "../src/slhdsa.js";
import { x25519Dh, x25519PublicKey } from "../src/x25519.js";
import { xwingDecapsulate, xwingEncapsulate, xwingPublicKey } from "../src/xwing.js";

function code(fn: () => unknown): string {
  try {
    fn();
  } catch (e) {
    if (e instanceof Error && "code" in e && typeof e.code === "string") return e.code;
    throw e;
  }
  return "OK";
}

interface EsKey {
  readonly signer: { kid: string; privateKey: KeyObject };
  readonly verify: JwsVerifyKey;
}

function esKey(kid: string): EsKey {
  const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const jwk = publicKey.export({ format: "jwk" });
  return {
    signer: { kid, privateKey },
    verify: {
      alg: "ES256",
      x: Buffer.from(String(jwk.x), "base64url"),
      y: Buffer.from(String(jwk.y), "base64url"),
    },
  };
}

describe("perfiles", () => {
  it("el registro es inmutable y classic no ofrece KEM", () => {
    expect(PROFILE_REGISTRY.classic.signatureAlgs).toEqual(["ES256"]);
    expect(PROFILE_REGISTRY.hybrid.signatureAlgs).toEqual(["ES256", "ML-DSA-65"]);
    expect(PROFILE_REGISTRY.hybrid.kemIds).toEqual(["xwing"]);
    expect(PROFILE_REGISTRY.pq.kemIds).toEqual(["mlkem1024"]);
    expect(PROFILE_REGISTRY.classic.kemIds).toEqual([]);
    expect(Object.isFrozen(PROFILE_REGISTRY.hybrid)).toBe(true);
    expect(isPqProfile("hybrid")).toBe(true);
    expect(isPqProfile("turbo")).toBe(false);
    expect(code(() => profileSpec("turbo"))).toBe("UNKNOWN_PROFILE");
  });

  it("el perfil por defecto es classic y el cliente gana sobre el tenant", () => {
    expect(resolveProfile({})).toBe("classic");
    expect(resolveProfile({}, { tenant: "acme", client: "c1" })).toBe("classic");
    const policy = validatePolicy({
      default: "hybrid",
      tenants: { acme: "pq", beta: "classic" },
      clients: { acme: { c1: "classic" } },
    });
    expect(resolveProfile(policy)).toBe("hybrid");
    expect(resolveProfile(policy, { tenant: "zeta" })).toBe("hybrid");
    expect(resolveProfile(policy, { tenant: "acme" })).toBe("pq");
    expect(resolveProfile(policy, { tenant: "acme", client: "c2" })).toBe("pq");
    expect(resolveProfile(policy, { tenant: "acme", client: "c1" })).toBe("classic");
    expect(resolveProfile(policy, { tenant: "beta", client: "x" })).toBe("classic");
    expect(resolveProfile(policy, { client: "c1" })).toBe("hybrid");
  });

  it("no hereda del prototipo y falla cerrado con perfiles ajenos", () => {
    const policy = validatePolicy({ default: "hybrid", tenants: {} });
    expect(resolveProfile(policy, { tenant: "__proto__" })).toBe("hybrid");
    expect(resolveProfile(policy, { tenant: "constructor", client: "toString" })).toBe("hybrid");
    expect(code(() => validatePolicy({ default: "x" as never }))).toBe("UNKNOWN_PROFILE");
    expect(code(() => validatePolicy({ tenants: { a: "x" as never } }))).toBe("UNKNOWN_PROFILE");
    expect(code(() => validatePolicy({ clients: { a: { b: "x" as never } } }))).toBe(
      "UNKNOWN_PROFILE",
    );
    expect(code(() => validatePolicy({ tenants: [] as never }))).toBe("INVALID_POLICY");
    expect(code(() => validatePolicy({ clients: 1 as never }))).toBe("INVALID_POLICY");
    expect(code(() => validatePolicy(null as never))).toBe("INVALID_POLICY");
    expect(code(() => resolveProfile({ default: "x" as never }))).toBe("UNKNOWN_PROFILE");
  });

  it("detecta el soporte nativo sin romper (en Node 22.16 no hay)", () => {
    const n = detectNativePq();
    expect(typeof n.mlKem).toBe("boolean");
    expect(typeof n.mlDsa).toBe("boolean");
    expect(detectNativePq()).toBe(n);
  });
});

describe("X25519 y X-Wing", () => {
  it("rechaza largos inválidos y puntos de orden bajo", () => {
    expect(code(() => x25519PublicKey(Buffer.alloc(31)))).toBe("BAD_KEY_LENGTH");
    expect(code(() => x25519Dh(Buffer.alloc(32, 1), Buffer.alloc(31)))).toBe("BAD_KEY_LENGTH");
    expect(code(() => x25519Dh(Buffer.alloc(32, 1), Buffer.alloc(32)))).toBe("DECRYPT_FAILED");
  });

  it("round trip aleatorio y rechazo implícito", () => {
    const seed = Buffer.alloc(32, 7);
    const pk = xwingPublicKey(seed);
    const { ss, ct } = xwingEncapsulate(pk);
    expect(xwingDecapsulate(ct, seed).equals(ss)).toBe(true);
    const bad = Buffer.from(ct);
    bad[3] = (bad[3] ?? 0) ^ 1;
    const other = xwingDecapsulate(bad, seed);
    expect(other.equals(ss)).toBe(false);
    const zeroX = Buffer.from(ct);
    zeroX.fill(0, 1088);
    expect(code(() => xwingDecapsulate(zeroX, seed))).toBe("DECRYPT_FAILED");
  });
});

describe("ML-KEM", () => {
  it("round trip aleatorio y validaciones", () => {
    const { ek, dk } = mlkemKeygen("ML-KEM-1024", Buffer.alloc(64, 3));
    const { c, k } = mlkemEncaps("ML-KEM-768", mlkemKeygen("ML-KEM-768", Buffer.alloc(64, 4)).ek);
    expect(c.length).toBe(1088);
    expect(
      Buffer.from(mlkemDecaps("ML-KEM-1024", dk, mlkemEncaps("ML-KEM-1024", ek).c)).length,
    ).toBe(32);
    expect(k.length).toBe(32);
    expect(code(() => mlkemKeygen("ML-KEM-512", Buffer.alloc(64)))).toBe("UNKNOWN_PARAMETER_SET");
    expect(code(() => mlkemKeygen("ML-KEM-768", Buffer.alloc(63)))).toBe("BAD_KEY_LENGTH");
    expect(code(() => mlkemEncaps("ML-KEM-768", Buffer.alloc(10)))).toBe("BAD_KEY");
    expect(code(() => mlkemDecaps("ML-KEM-768", Buffer.alloc(10), Buffer.alloc(10)))).toBe(
      "BAD_CIPHERTEXT",
    );
  });
});

describe("GHE-1", () => {
  for (const kemId of ["xwing", "mlkem1024"]) {
    it(`${kemId}: round trip, contexto y copias independientes`, () => {
      const kp = gheGenerateKeyPair(kemId);
      expect(ghePublicKey(kemId, kp.privateKey).equals(kp.publicKey)).toBe(true);
      const env = gheSeal({
        kemId,
        recipientPublicKey: kp.publicKey,
        context: "ctx:a",
        plaintext: Buffer.from("hola"),
      });
      const env2 = gheSeal({
        kemId,
        recipientPublicKey: kp.publicKey,
        context: "ctx:a",
        plaintext: Buffer.from("hola"),
      });
      expect(env).not.toBe(env2); // cada sobre usa IV y encapsulación nuevos
      expect(gheKemId(env)).toBe(kemId);
      expect(
        gheOpen({ envelope: env, recipientPrivateKey: kp.privateKey, context: "ctx:a" }).toString(),
      ).toBe("hola");
      expect(
        code(() =>
          gheOpen({ envelope: env, recipientPrivateKey: kp.privateKey, context: "ctx:b" }),
        ),
      ).toBe("DECRYPT_FAILED");
    });
  }

  it("los perfiles restringen el KEM", () => {
    const x = gheGenerateKeyPair("xwing");
    const m = gheGenerateKeyPair("mlkem1024");
    const sealX = (profile: "classic" | "hybrid" | "pq") =>
      gheSeal({
        kemId: "xwing",
        recipientPublicKey: x.publicKey,
        context: "c",
        plaintext: Buffer.alloc(0),
        profile,
      });
    expect(code(() => sealX("hybrid"))).toBe("OK");
    expect(code(() => sealX("pq"))).toBe("KEM_NOT_ALLOWED");
    expect(code(() => sealX("classic"))).toBe("PROFILE_FORBIDS");
    expect(code(() => sealX("turbo" as never))).toBe("UNKNOWN_PROFILE");
    const envM = gheSeal({
      kemId: "mlkem1024",
      recipientPublicKey: m.publicKey,
      context: "c",
      plaintext: Buffer.alloc(0),
      profile: "pq",
    });
    expect(
      code(() =>
        gheOpen({
          envelope: envM,
          recipientPrivateKey: m.privateKey,
          context: "c",
          profile: "hybrid",
        }),
      ),
    ).toBe("KEM_NOT_ALLOWED");
    expect(
      code(() =>
        gheOpen({
          envelope: envM,
          recipientPrivateKey: m.privateKey,
          context: "c",
          profile: "classic",
        }),
      ),
    ).toBe("PROFILE_FORBIDS");
    expect(allowedKemIds("pq")).toEqual(["mlkem1024"]);
    expect(code(() => gheKemId("ghe1.a.b"))).toBe("BAD_FORMAT");
    expect(code(() => ghePublicKey("xwing", Buffer.alloc(5)))).toBe("BAD_KEY_LENGTH");
    expect(code(() => gheGenerateKeyPair("nope"))).toBe("UNKNOWN_KEM");
  });

  it("validaciones de seal", () => {
    const kp = gheGenerateKeyPair("xwing");
    const base = {
      kemId: "xwing",
      recipientPublicKey: kp.publicKey,
      context: "c",
      plaintext: Buffer.alloc(1),
    };
    expect(code(() => gheSeal({ ...base, context: "" }))).toBe("INVALID_CONTEXT");
    expect(code(() => gheSeal({ ...base, context: "a".repeat(256) }))).toBe("INVALID_CONTEXT");
    expect(code(() => gheSeal({ ...base, context: 5 as never }))).toBe("INVALID_CONTEXT");
    expect(code(() => gheSeal({ ...base, recipientPublicKey: Buffer.alloc(4) }))).toBe(
      "BAD_KEY_LENGTH",
    );
    expect(code(() => gheSeal({ ...base, kemId: "x" }))).toBe("UNKNOWN_KEM");
  });
});

describe("ML-DSA-65 y AKP", () => {
  it("firma aleatoria (hedged): dos firmas difieren y ambas verifican", () => {
    const seed = mldsa65GenerateSeed();
    const { publicKey } = mldsa65KeyPairFromSeed(seed);
    const a = mldsa65Sign(seed, Buffer.from("m"));
    const b = mldsa65Sign(seed, Buffer.from("m"));
    expect(Buffer.from(a).equals(Buffer.from(b))).toBe(false);
    expect(mldsa65Verify(publicKey, Buffer.from("m"), a)).toBe(true);
    expect(mldsa65Verify(publicKey, Buffer.from("n"), a)).toBe(false);
    expect(mldsa65Verify(publicKey, Buffer.from("m"), a, Buffer.from("ctx"))).toBe(false);
    const d1 = mldsa65SignDeterministic(seed, Buffer.from("m"));
    expect(
      Buffer.from(d1).equals(Buffer.from(mldsa65SignDeterministic(seed, Buffer.from("m")))),
    ).toBe(true);
    expect(a.length).toBe(MLDSA65_SIGNATURE_LEN);
    expect(publicKey.length).toBe(MLDSA65_PUBLIC_KEY_LEN);
  });

  it("validaciones", () => {
    const seed = mldsa65GenerateSeed();
    const { publicKey } = mldsa65KeyPairFromSeed(seed);
    const sig = mldsa65Sign(seed, Buffer.from("m"));
    expect(code(() => mldsa65KeyPairFromSeed(Buffer.alloc(31)))).toBe("BAD_KEY_LENGTH");
    expect(code(() => mldsa65Sign(seed, Buffer.from("m"), Buffer.alloc(256)))).toBe(
      "INVALID_CONTEXT",
    );
    expect(mldsa65Verify(publicKey.subarray(1), Buffer.from("m"), sig)).toBe(false);
    expect(mldsa65Verify(publicKey, Buffer.from("m"), sig.subarray(1))).toBe(false);
    expect(mldsa65Verify(publicKey, Buffer.from("m"), sig, Buffer.alloc(256))).toBe(false);
    expect(mldsa65Verify(Buffer.alloc(MLDSA65_PUBLIC_KEY_LEN, 255), Buffer.from("m"), sig)).toBe(
      false,
    );
  });

  it("JWK AKP: round trip, thumbprint estable y rechazos", () => {
    const seed = mldsa65GenerateSeed();
    const priv = akpJwkFromSeed(seed, "k1", true);
    const imp = importAkpJwk(priv);
    expect(imp.seed?.equals(seed)).toBe(true);
    expect(imp.thumbprint).toBe(importAkpJwk(akpJwkFromSeed(seed, "otro", false)).thumbprint);
    expect(imp.publicKey.length).toBe(MLDSA65_PUBLIC_KEY_LEN);
    expect(code(() => importAkpJwk(null))).toBe("UNSUPPORTED_KEY");
    expect(code(() => importAkpJwk({ kty: "AKP", alg: "ML-DSA-65", pub: 5 }))).toBe("BAD_KEY");
    expect(code(() => importAkpJwk({ ...priv, priv: 5 }))).toBe("BAD_KEY");
    expect(code(() => importAkpJwk({ ...priv, priv: b64uEncode(Buffer.alloc(31)) }))).toBe(
      "BAD_KEY_LENGTH",
    );
    const other = akpJwkFromSeed(mldsa65GenerateSeed(), "k2", true);
    expect(code(() => importAkpJwk({ ...priv, priv: other.priv }))).toBe("KEY_MISMATCH");
  });
});

describe("SLH-DSA-SHA2-128s", () => {
  it("firma y verifica (aleatoria y determinista)", () => {
    const kp = slhdsa128sKeygen(Buffer.alloc(48, 9));
    const msg = Buffer.from("raíz de confianza");
    const sig = slhdsa128sSign(kp.secretKey, msg);
    expect(slhdsa128sVerify(kp.publicKey, msg, sig)).toBe(true);
    const det = slhdsa128sSignWith(kp.secretKey, msg, Buffer.from("ctx"), true);
    expect(slhdsa128sVerify(kp.publicKey, msg, det, Buffer.from("ctx"))).toBe(true);
    expect(slhdsa128sVerify(kp.publicKey, msg, det)).toBe(false);
    expect(slhdsa128sVerify(kp.publicKey, Buffer.from("x"), sig)).toBe(false);
    expect(code(() => slhdsa128sKeygen(Buffer.alloc(47)))).toBe("BAD_KEY_LENGTH");
    expect(code(() => slhdsa128sSign(Buffer.alloc(3), msg))).toBe("BAD_KEY_LENGTH");
    expect(code(() => slhdsa128sSign(kp.secretKey, msg, Buffer.alloc(256)))).toBe(
      "INVALID_CONTEXT",
    );
    expect(slhdsa128sVerify(kp.publicKey, msg, sig, Buffer.alloc(256))).toBe(false);
    expect(slhdsa128sVerify(kp.publicKey.subarray(1), msg, sig)).toBe(false);
  }, 120_000);
});

describe("JWS híbrido: ida y vuelta", () => {
  const es = esKey("es-1");
  const seed = mldsa65GenerateSeed();
  const pq = { kid: "pq-1", seed };
  const keys = (kid: string): JwsVerifyKey | undefined =>
    kid === "es-1"
      ? es.verify
      : kid === "pq-1"
        ? { alg: "ML-DSA-65", publicKey: mldsa65KeyPairFromSeed(seed).publicKey }
        : undefined;
  const payload = Buffer.from('{"sub":"u1"}');

  it("cada forma verifica bajo cada perfil que la admite", () => {
    const json = signJwsJson(payload, "at+jwt", es.signer, pq);
    const es256 = signJwsCompact("ES256", payload, "at+jwt", { es: es.signer });
    const mldsa = signJwsCompact("ML-DSA-65", payload, "at+jwt", { pq });
    const pqs = signJwsCompactPqs(payload, "at+jwt", es.signer, pq);
    const run = (token: string, profile: string) => verifyJws({ token, profile, keys });
    expect(run(json, "hybrid").algorithms).toEqual(["ES256", "ML-DSA-65"]);
    expect(run(json, "hybrid").payload.equals(payload)).toBe(true);
    expect(run(es256, "classic").algorithms).toEqual(["ES256"]);
    expect(run(mldsa, "pq").algorithms).toEqual(["ML-DSA-65"]);
    expect(run(pqs, "hybrid").algorithms).toEqual(["ES256", "ML-DSA-65"]);
    expect(code(() => run(es256, "hybrid"))).toBe("PQ_SIGNATURE_MISSING");
    expect(code(() => run(mldsa, "classic"))).toBe("CLASSIC_SIGNATURE_MISSING");
    expect(code(() => run(json, "turbo"))).toBe("UNKNOWN_PROFILE");
  });

  it("errores de uso y estructura", () => {
    expect(code(() => signJwsCompact("ES256", payload, "t", {}))).toBe("INVALID_ARGUMENT");
    expect(code(() => signJwsCompact("ML-DSA-65", payload, "t", { es: es.signer }))).toBe(
      "INVALID_ARGUMENT",
    );
    const bad = (token: string) => code(() => verifyJws({ token, profile: "classic", keys }));
    expect(bad("[]")).toBe("BAD_JWS");
    expect(bad("{")).toBe("BAD_JWS");
    expect(bad('{"payload":1,"signatures":[]}')).toBe("BAD_JWS");
    expect(bad('{"payload":"AA","signatures":[1]}')).toBe("BAD_JWS");
    expect(bad('{"payload":"AA","signatures":[{"protected":"AA"}]}')).toBe("BAD_JWS");
    expect(bad('{"payload":"AA","signatures":[{"protected":"AA","x":"y"}]}')).toBe("BAD_JWS");
    expect(bad('{"payload":"AA","signatures":[{"protected":5,"signature":"AA"}]}')).toBe("BAD_JWS");
    expect(
      bad(
        `{"payload":"AA","signatures":[{"protected":"${b64uEncode(Buffer.from("[]"))}","signature":"AA"}]}`,
      ),
    ).toBe("BAD_JWS");
    expect(bad("a.b")).toBe("BAD_JWS");
    expect(bad("..")).toBe("BAD_JWS");
  });
});

describe("GRS1-MLDSA65: ida y vuelta (firma aleatoria)", () => {
  const seed = mldsa65GenerateSeed();
  const pub = mldsa65KeyPairFromSeed(seed).publicKey;
  const req: GrsRequest = {
    method: "POST",
    target: "/v1/items?x=1",
    headers: [["Host", "api.example.com"]],
    body: Buffer.from("{}"),
  };

  it("firma, verifica y rechaza el esquema equivocado", () => {
    const signed = signRequest({
      kid: "pq-1",
      key: { alg: "mldsa65", seed },
      request: req,
      signedHeaders: ["host"],
      ts: 1700000000,
    });
    expect(signed.authorization.startsWith("GRS1-MLDSA65 ")).toBe(true);
    const keys = (kid: string) =>
      kid === "pq-1" ? ({ alg: "mldsa65", publicKey: pub } as const) : undefined;
    const ok = verifyRequestSignature({
      request: req,
      authorization: signed.authorization,
      keys,
      now: 1700000000,
    });
    expect(ok.kid).toBe("pq-1");
    const hmac = () => ({ alg: "hmac", key: Buffer.alloc(32) }) as const;
    expect(
      code(() =>
        verifyRequestSignature({
          request: req,
          authorization: signed.authorization,
          keys: hmac,
          now: 1700000000,
        }),
      ),
    ).toBe("ALG_MISMATCH");
  });
});
