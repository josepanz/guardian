// Conformidad contra spec/vectors/pq: KAT de NIST (ML-KEM, ML-DSA, SLH-DSA), X-Wing del draft-11,
// GHE-1, JWS híbrido/AKP y GRS1-MLDSA65. Solo se compara bytes donde la spec lo permite
// (variante determinista de ML-DSA); el resto verifica firmas dadas.
import {
  importAkpJwk,
  akpJwkFromSeed,
  akpThumbprint,
  mldsa65KeyPairFromSeed,
  mldsa65SignWithSecretKey,
  mldsa65Verify,
} from "../src/mldsa.js";
import { gheOpen, ghePublicKey, sealWithRandomness } from "../src/ghe.js";
import {
  signRequestWithNonce,
  verifyRequestSignature,
  type GrsRequest,
  type GrsVerifyKey,
} from "../src/grs.js";
import { verifyJws, type JwsVerifyKey } from "../src/jws-hybrid.js";
import { mlkemDecaps, mlkemEncapsDerand, mlkemKeygen } from "../src/mlkem.js";
import { slhdsa128sKeygen, slhdsa128sVerify } from "../src/slhdsa.js";
import { xwingDecapsulate, xwingEncapsulateDerand, xwingPublicKey } from "../src/xwing.js";
import { arr, hex, num, rec, runVectors, str, toHexStr } from "./support/vectors.js";

runVectors("pq/mlkem.json", {
  "mlkem-keygen": (i) => {
    const r = mlkemKeygen(str(i["param"]), hex(i["seed_hex"]));
    return { ek_hex: toHexStr(r.ek), dk_hex: toHexStr(r.dk) };
  },
  "mlkem-encaps": (i) => {
    const r = mlkemEncapsDerand(str(i["param"]), hex(i["ek_hex"]), hex(i["m_hex"]));
    return { c_hex: toHexStr(r.c), k_hex: toHexStr(r.k) };
  },
  "mlkem-decaps": (i) => ({
    k_hex: toHexStr(mlkemDecaps(str(i["param"]), hex(i["dk_hex"]), hex(i["c_hex"]))),
  }),
});

function checkParam(i: Record<string, unknown>): void {
  if (str(i["param"]) !== "ML-DSA-65") throw new Error("parámetro inesperado");
}

runVectors("pq/mldsa65.json", {
  "mldsa-keygen": (i) => {
    checkParam(i);
    const r = mldsa65KeyPairFromSeed(hex(i["seed_hex"]));
    return { pk_hex: toHexStr(r.publicKey), sk_hex: toHexStr(r.secretKey) };
  },
  // única comparación de bytes de una firma ML-DSA: la variante determinista de FIPS 204
  "mldsa-sign-det": (i) => {
    checkParam(i);
    return {
      signature_hex: toHexStr(
        mldsa65SignWithSecretKey(
          hex(i["sk_hex"]),
          hex(i["message_hex"]),
          hex(i["context_hex"]),
          true,
        ),
      ),
    };
  },
  "mldsa-verify": (i) => {
    checkParam(i);
    return {
      valid: mldsa65Verify(
        hex(i["pk_hex"]),
        hex(i["message_hex"]),
        hex(i["signature_hex"]),
        hex(i["context_hex"]),
      ),
    };
  },
});

runVectors("pq/slhdsa.json", {
  "slhdsa-keygen": (i) => {
    const r = slhdsa128sKeygen(hex(i["seed_hex"]));
    return { pk_hex: toHexStr(r.publicKey), sk_hex: toHexStr(r.secretKey) };
  },
  "slhdsa-verify": (i) => ({
    valid: slhdsa128sVerify(
      hex(i["pk_hex"]),
      hex(i["message_hex"]),
      hex(i["signature_hex"]),
      hex(i["context_hex"]),
    ),
  }),
});

runVectors("pq/xwing.json", {
  "xwing-keygen": (i) => ({ pk_hex: toHexStr(xwingPublicKey(hex(i["seed_hex"]))) }),
  "xwing-encaps": (i) => {
    const r = xwingEncapsulateDerand(hex(i["pk_hex"]), hex(i["eseed_hex"]));
    return { ct_hex: toHexStr(r.ct), ss_hex: toHexStr(r.ss) };
  },
  "xwing-decaps": (i) => ({
    ss_hex: toHexStr(xwingDecapsulate(hex(i["ct_hex"]), hex(i["seed_hex"]))),
  }),
});

runVectors("pq/ghe1.json", {
  "ghe1-seal": (i) => {
    const kemId = str(i["kem_id"]);
    const pk = ghePublicKey(kemId, hex(i["seed_hex"]));
    const r = sealWithRandomness(
      {
        kemId,
        recipientPublicKey: pk,
        context: str(i["context"]),
        plaintext: hex(i["plaintext_hex"]),
      },
      hex(i["eseed_hex"]),
      hex(i["iv_hex"]),
    );
    return {
      public_key_hex: toHexStr(pk),
      shared_secret_hex: r.shared,
      key_hex: r.key,
      aad_hex: r.aad,
      envelope: r.envelope,
    };
  },
  "ghe1-open": (i) => {
    const allowed = i["allowed_kem_ids"];
    return {
      plaintext_hex: toHexStr(
        gheOpen({
          envelope: str(i["envelope"]),
          recipientPrivateKey: hex(i["seed_hex"]),
          context: str(i["context"]),
          ...(allowed === undefined ? {} : { allowedKemIds: arr(allowed).map(str) }),
        }),
      ),
    };
  },
});

function jwsKeys(x: unknown): (kid: string) => JwsVerifyKey | undefined {
  const keys = rec(x);
  return (kid) => {
    if (!Object.hasOwn(keys, kid)) return undefined;
    const k = rec(keys[kid]);
    return str(k["alg"]) === "ES256"
      ? { alg: "ES256", x: hex(k["x_hex"]), y: hex(k["y_hex"]) }
      : { alg: "ML-DSA-65", publicKey: hex(k["public_hex"]) };
  };
}

runVectors("pq/jws.json", {
  "akp-jwk": (i) => {
    const seed = hex(i["seed_hex"]);
    const priv = akpJwkFromSeed(seed, str(i["kid"]), true);
    return {
      public_jwk: akpJwkFromSeed(seed, str(i["kid"]), false),
      private_jwk: priv,
      thumbprint: akpThumbprint(priv),
    };
  },
  "akp-import": (i) => {
    const r = importAkpJwk(i["jwk"]);
    return { public_hex: toHexStr(r.publicKey), thumbprint: r.thumbprint };
  },
  "jws-verify": (i) => {
    const r = verifyJws({
      token: str(i["token"]),
      profile: str(i["policy"]),
      keys: jwsKeys(i["keys"]),
    });
    return { valid: true, algorithms: [...r.algorithms], payload_b64u: r.payloadB64 };
  },
});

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

runVectors("pq/grs1-mldsa65.json", {
  "grs1-sign": (i) => {
    const r = signRequestWithNonce(
      {
        kid: str(i["kid"]),
        key: { alg: "mldsa65", seed: hex(rec(i["key"])["seed_hex"]) },
        request: request(i["request"]),
        signedHeaders: arr(i["signed_headers"]).map(str),
        ts: Number(str(i["ts"])),
      },
      hex(i["nonce_hex"]),
      true, // determinista: la única comparación de bytes de una firma ML-DSA
    );
    return {
      nonce: r.nonce,
      canonical: r.canonical,
      signature: r.signature,
      authorization: r.authorization,
    };
  },
  "grs1-verify": (i) => {
    const keys = rec(i["keys"]);
    const resolve = (kid: string): GrsVerifyKey | undefined => {
      if (!Object.hasOwn(keys, kid)) return undefined;
      const k = rec(keys[kid]);
      return str(k["alg"]) === "mldsa65"
        ? { alg: "mldsa65", publicKey: hex(k["public_hex"]) }
        : { alg: "hmac", key: hex(k["key_hex"]) };
    };
    const r = verifyRequestSignature({
      request: request(i["request"]),
      authorization: str(i["authorization"]),
      keys: resolve,
      now: num(i["now"]),
      skewSeconds: num(i["skew"]),
    });
    return { valid: true, kid: r.kid, nonce: r.nonce };
  },
});
