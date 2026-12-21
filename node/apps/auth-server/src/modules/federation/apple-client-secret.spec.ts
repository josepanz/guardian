import { generateKeyPairSync, verify, type KeyObject } from "node:crypto";
import {
  APPLE_SECRET_TTL_SECONDS,
  buildAppleClientSecret,
  parseApplePrivateKey,
} from "./apple-client-secret";

const p256 = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
const pem = p256.privateKey.export({ type: "pkcs8", format: "pem" }).toString();

const parts = (
  jwt: string,
): {
  header: Record<string, unknown>;
  claims: Record<string, unknown>;
  signingInput: string;
  sig: Buffer;
} => {
  const [h, p, s] = jwt.split(".") as [string, string, string];
  return {
    header: JSON.parse(Buffer.from(h, "base64url").toString("utf8")) as Record<string, unknown>,
    claims: JSON.parse(Buffer.from(p, "base64url").toString("utf8")) as Record<string, unknown>,
    signingInput: `${h}.${p}`,
    sig: Buffer.from(s, "base64url"),
  };
};

describe("client_secret de Sign in with Apple", () => {
  const key: KeyObject = p256.privateKey;

  it("es un JWT ES256 con kid, iss=Team ID, sub=Services ID, aud de Apple, iat y exp corto", () => {
    const jwt = buildAppleClientSecret({
      teamId: "TEAM123456",
      keyId: "KEY1234567",
      clientId: "com.example.web",
      key,
      nowSeconds: 1_800_000_000,
    });
    const { header, claims, signingInput, sig } = parts(jwt);
    expect(header).toEqual({ alg: "ES256", kid: "KEY1234567", typ: "JWT" });
    expect(claims).toEqual({
      iss: "TEAM123456",
      sub: "com.example.web",
      aud: "https://appleid.apple.com",
      iat: 1_800_000_000,
      exp: 1_800_000_000 + APPLE_SECRET_TTL_SECONDS,
    });
    expect(APPLE_SECRET_TTL_SECONDS).toBeLessThanOrEqual(3600);
    expect(sig).toHaveLength(64); // r || s (JWS), no DER
    expect(
      verify(
        "sha256",
        Buffer.from(signingInput),
        { key: p256.publicKey, dsaEncoding: "ieee-p1363" },
        sig,
      ),
    ).toBe(true);
    // otra clave no verifica
    const other = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
    expect(
      verify(
        "sha256",
        Buffer.from(signingInput),
        { key: other.publicKey, dsaEncoding: "ieee-p1363" },
        sig,
      ),
    ).toBe(false);
  });

  it("respeta un ttl explícito", () => {
    const { claims } = parts(
      buildAppleClientSecret({
        teamId: "T",
        keyId: "K",
        clientId: "c",
        key,
        nowSeconds: 100,
        ttlSeconds: 60,
      }),
    );
    expect(claims.exp).toBe(160);
  });

  it("solo acepta una EC P-256 en PEM (con saltos reales o \\n literales); el resto es undefined", () => {
    expect(parseApplePrivateKey(pem)).toBeDefined();
    expect(parseApplePrivateKey(pem.trim().replace(/\n/g, "\\n"))).toBeDefined();
    const p384 = generateKeyPairSync("ec", { namedCurve: "secp384r1" });
    const rsa = generateKeyPairSync("rsa", { modulusLength: 2048 });
    for (const bad of [
      "",
      "no es una clave",
      "-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----",
      p384.privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
      rsa.privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
      "x".repeat(5000),
    ]) {
      expect(parseApplePrivateKey(bad)).toBeUndefined();
    }
    // una clave pública no sirve para firmar
    expect(
      parseApplePrivateKey(p256.publicKey.export({ type: "spki", format: "pem" }).toString()),
    ).toBeUndefined();
  });
});
