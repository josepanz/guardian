import { checkVerifyRequest, verifyCacheKey, verifyCacheTtl } from "../src/credential-verify.js";
import { parseGrsCanonical, verifyCanonicalSignature, type GrsVerifyKey } from "../src/grs.js";
import { hex, num, optNum, rec, runVectors, str } from "./support/vectors.js";

function verifyKeys(x: unknown): (kid: string) => GrsVerifyKey | undefined {
  const keys = rec(x);
  return (kid) => {
    if (!Object.hasOwn(keys, kid)) return undefined;
    const k = rec(keys[kid]);
    switch (str(k.alg)) {
      case "hmac":
        return { alg: "hmac", key: hex(k.key_hex) };
      case "es256":
        return { alg: "es256", x: hex(k.x_hex), y: hex(k.y_hex) };
      default:
        return { alg: "ed25519", publicKey: hex(k.public_hex) };
    }
  };
}

runVectors("credential-verify.json", {
  "cv-request-check": (i) => ({ valid: true, type: checkVerifyRequest(i.request).type }),
  "cv-canonical-parse": (i) => {
    const p = parseGrsCanonical(str(i.canonical));
    return { method: p.method, ts: p.ts, nonce: p.nonce, signed_headers: p.signedHeaders };
  },
  "cv-grs-verify": (i) => {
    const req = checkVerifyRequest(i.request);
    if (req.type !== "grs1") throw Object.assign(new Error("BAD_TYPE"), { code: "BAD_TYPE" });
    const v = verifyCanonicalSignature({
      scheme: req.scheme,
      kid: req.kid,
      canonical: req.canonical,
      signature: req.signature,
      keys: verifyKeys(i.keys),
      now: num(i.now),
      skewSeconds: num(i.skew),
    });
    return { valid: true, kid: v.kid, nonce: v.nonce };
  },
  "cv-cache-ttl": (i) => ({
    cache_ttl: verifyCacheTtl({
      type: str(i.type),
      now: num(i.now),
      configuredTtl: num(i.configured_ttl),
      exp: optNum(i.exp) ?? null,
    }),
  }),
  "cv-cache-key": (i) => ({ key: verifyCacheKey(str(i.type), str(i.credential)) }),
});
