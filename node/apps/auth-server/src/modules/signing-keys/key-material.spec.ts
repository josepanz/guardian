import { createPublicKey, sign, verify } from "node:crypto";
import { generateSigningKey, privateKeyFromMaterial } from "./key-material";

describe("key-material", () => {
  it("ES256: el material de 32 bytes reconstruye la clave y firma verificablemente", () => {
    const g = generateSigningKey("ES256");
    expect(g.material).toHaveLength(32);
    expect(g.gkbAlg).toBe("ec-p256");
    expect(g.publicJwk).toMatchObject({ kty: "EC", crv: "P-256", alg: "ES256", use: "sig" });
    expect(g.publicJwk.kid).toBe(g.kid);
    const priv = privateKeyFromMaterial("ES256", g.material);
    const sig = sign("sha256", Buffer.from("m"), { key: priv, dsaEncoding: "ieee-p1363" });
    const pub = createPublicKey({ key: { ...g.publicJwk }, format: "jwk" });
    expect(verify("sha256", Buffer.from("m"), { key: pub, dsaEncoding: "ieee-p1363" }, sig)).toBe(
      true,
    );
  });

  it("RS256: p ‖ q alcanza para reconstruir la clave privada completa", () => {
    const g = generateSigningKey("RS256");
    expect(g.gkbAlg).toBe("raw");
    expect(g.material).toHaveLength(256); // cabe en el máximo de 1024 bytes de `raw`
    expect(g.publicJwk).toMatchObject({ kty: "RSA", alg: "RS256", use: "sig" });
    const priv = privateKeyFromMaterial("RS256", g.material);
    const sig = sign("sha256", Buffer.from("m"), priv);
    const pub = createPublicKey({ key: { ...g.publicJwk }, format: "jwk" });
    expect(verify("sha256", Buffer.from("m"), pub, sig)).toBe(true);
  });

  it("genera kids distintos en cada llamada", () => {
    expect(generateSigningKey("ES256").kid).not.toBe(generateSigningKey("ES256").kid);
  });

  it("rechaza material RSA con largo inválido", () => {
    expect(() => privateKeyFromMaterial("RS256", Buffer.alloc(10))).toThrow("INVALID_KEY_LENGTH");
  });
});
