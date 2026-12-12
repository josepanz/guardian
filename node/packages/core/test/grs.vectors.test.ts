import type { KeyObject } from "node:crypto";
import { ed25519PrivateKeyFromSeed, p256PrivateKeyFromScalar } from "../src/asym.js";
import {
  apiKeySigningKey,
  canonicalPath,
  canonicalQuery,
  canonicalRequest,
  bodyHashHex,
  signRequestWithNonce,
  verifyRequest,
  type GrsRequest,
  type GrsSignKey,
  type GrsVerifyKey,
  verifyRequestSignature,
} from "../src/grs.js";
import { MemoryNonceStore, type NonceStore } from "../src/nonce-store.js";
import { KeyRing } from "../src/gkd.js";
import { arr, bool, hex, num, rec, runVectors, settle, str, toHexStr } from "./support/vectors.js";

function request(x: unknown): GrsRequest {
  const r = rec(x);
  return {
    method: str(r["method"]),
    target: str(r["target"]),
    headers: arr(r["headers"]).map((h): [string, string] => {
      const [n, v] = arr(h);
      return [str(n), str(v)];
    }),
    body: hex(r["body_hex"]),
  };
}

function signKey(x: unknown): GrsSignKey {
  const k = rec(x);
  if (k["key_hex"] !== undefined) return { alg: "hmac", key: hex(k["key_hex"]) };
  const privateKey: KeyObject =
    k["seed_hex"] !== undefined
      ? ed25519PrivateKeyFromSeed(hex(k["seed_hex"]))
      : p256PrivateKeyFromScalar(hex(`${str(k["scalar_hex"]).padStart(64, "0")}`));
  return { alg: k["seed_hex"] !== undefined ? "ed25519" : "es256", privateKey };
}

function verifyKeys(x: unknown): (kid: string) => GrsVerifyKey | undefined {
  const keys = rec(x);
  return (kid) => {
    if (!Object.hasOwn(keys, kid)) return undefined;
    const k = rec(keys[kid]);
    switch (str(k["alg"])) {
      case "hmac":
        return { alg: "hmac", key: hex(k["key_hex"]) };
      case "es256":
        return { alg: "es256", x: hex(k["x_hex"]), y: hex(k["y_hex"]) };
      default:
        return { alg: "ed25519", publicKey: hex(k["public_hex"]) };
    }
  };
}

runVectors("grs1.json", {
  "grs1-hmac-key": (i) => {
    if (i["mode"] === "apikey") return { key_hex: toHexStr(apiKeySigningKey(str(i["secret"]))) };
    const version = num(i["version"]);
    const ring = KeyRing.fromRootHex(str(i["root_hex"]), { [String(version)]: "active" });
    return {
      key_hex: toHexStr(ring.derive("webhook", version, arr(i["segments"]).map(str), "issue")),
    };
  },
  "grs1-canonical-path": (i) => ({ canonical: canonicalPath(str(i["path"])) }),
  "grs1-canonical-query": (i) => ({ canonical: canonicalQuery(str(i["query"])) }),
  "grs1-canonical-request": (i) => {
    const req = request(i["request"]);
    return {
      canonical: canonicalRequest(
        req,
        arr(i["signed_headers"]).map(str),
        str(i["ts"]),
        str(i["nonce"]),
      ),
      body_sha256_hex: bodyHashHex(req.body),
    };
  },
  "grs1-sign": (i) => {
    const key = signKey(i["key"]);
    const r = signRequestWithNonce(
      {
        kid: str(i["kid"]),
        key,
        request: request(i["request"]),
        signedHeaders: arr(i["signed_headers"]).map(str),
        ts: Number(str(i["ts"])),
      },
      hex(i["nonce_hex"]),
    );
    expectScheme(str(i["scheme"]), r.authorization);
    return {
      nonce: r.nonce,
      canonical: r.canonical,
      signature: r.signature,
      authorization: r.authorization,
    };
  },
  "grs1-verify": (i) => {
    const r = verifyRequestSignature({
      request: request(i["request"]),
      authorization: str(i["authorization"]),
      keys: verifyKeys(i["keys"]),
      now: num(i["now"]),
      skewSeconds: num(i["skew"]),
    });
    return { valid: true, kid: r.kid, nonce: r.nonce };
  },
  "grs1-verify-sequence": async (i) => {
    let clock = 0;
    const memory = new MemoryNonceStore(() => clock);
    let available = true;
    const store: NonceStore = {
      consume: (k, ttl) =>
        available ? memory.consume(k, ttl) : Promise.reject(new Error("store caído")),
    };
    const results: unknown[] = [];
    for (const e of arr(i["events"])) {
      const ev = rec(e);
      clock = num(ev["now"]);
      available = ev["store_available"] === undefined ? true : bool(ev["store_available"]);
      results.push(
        await settle(() =>
          verifyRequest({
            request: request(ev["request"]),
            authorization: str(ev["authorization"]),
            keys: verifyKeys(i["keys"]),
            now: clock,
            skewSeconds: num(i["skew"]),
            store,
          }),
        ),
      );
    }
    return { results };
  },
});

function expectScheme(scheme: string, authorization: string): void {
  if (!authorization.startsWith(`${scheme} `)) throw new Error("esquema inesperado");
}
