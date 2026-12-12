import { createPublicKey, generateKeyPairSync, randomBytes } from "node:crypto";
import { akpJwkFromSeed, mldsa65GenerateSeed } from "@josepanz/guardian-core";
import { parsePublicJwk, sanitizePublicJwk } from "./signed-keys";

const code = (fn: () => unknown): string => {
  try {
    fn();
    return "OK";
  } catch (e) {
    return String((e as { code?: unknown }).code);
  }
};

describe("claves públicas GAK-1A como clave de verificación GRS-1", () => {
  it("acepta ES256 (P-256), Ed25519 y ML-DSA-65", () => {
    const es = createPublicKey(generateKeyPairSync("ec", { namedCurve: "P-256" }).privateKey);
    const ed = createPublicKey(generateKeyPairSync("ed25519").privateKey);
    expect(parsePublicJwk(es.export({ format: "jwk" })).alg).toBe("ES256");
    expect(parsePublicJwk(ed.export({ format: "jwk" })).alg).toBe("EdDSA");
    const pq = akpJwkFromSeed(mldsa65GenerateSeed(), "k1", false);
    expect(parsePublicJwk({ ...pq }).key.alg).toBe("mldsa65");
  });

  it("rechaza parte privada, puntos fuera de la curva, largos incorrectos y tipos desconocidos", () => {
    const ed = generateKeyPairSync("ed25519").privateKey.export({ format: "jwk" });
    expect(code(() => parsePublicJwk(ed))).toBe("PRIVATE_KEY_PRESENT");
    const bogus = {
      kty: "EC",
      crv: "P-256",
      x: randomBytes(32).toString("base64url"),
      y: randomBytes(32).toString("base64url"),
    };
    expect(code(() => parsePublicJwk(bogus))).not.toBe("OK");
    expect(code(() => parsePublicJwk({ kty: "OKP", crv: "Ed25519", x: "AAAA" }))).toBe(
      "BAD_KEY_LENGTH",
    );
    expect(code(() => parsePublicJwk({ kty: "RSA", n: "x", e: "AQAB" }))).toBe("UNSUPPORTED_KEY");
    expect(code(() => parsePublicJwk("nada"))).toBe("UNSUPPORTED_KEY");
    expect(code(() => sanitizePublicJwk({ kty: "AKP", priv: "x" }))).toBe("PRIVATE_KEY_PRESENT");
  });
});
