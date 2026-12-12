// Interoperabilidad Node <-> Java con fixtures versionados en spec/vectors/pq/cross/.
//  - `node.json` lo escribe este test con GUARDIAN_WRITE_CROSS=1; `java.json` lo escribe el test de Java.
//  - Por defecto cada lado verifica y abre LOS DOS archivos: un token híbrido y un sobre GHE-1
//    generados por Java se validan acá, y los de Node se validan en Java (CrossInteropTest).
//  - Las claves son efímeras y de prueba; no se reutilizan fuera de estos fixtures.
import { generateKeyPairSync } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { b64uEncode } from "../src/bytes.js";
import { gheGenerateKeyPair, gheOpen, gheSeal } from "../src/ghe.js";
import {
  signJwsCompact,
  signJwsCompactPqs,
  signJwsJson,
  verifyJws,
  type JwsVerifyKey,
} from "../src/jws-hybrid.js";
import { mldsa65GenerateSeed, mldsa65KeyPairFromSeed } from "../src/mldsa.js";
import { arr, hex, rec, str, toHexStr } from "./support/vectors.js";

const CROSS = resolve(dirname(fileURLToPath(import.meta.url)), "../../../../spec/vectors/pq/cross");
const PAYLOAD = Buffer.from(
  JSON.stringify({ iss: "https://auth.example.com", sub: "user-1", aud: "api", exp: 1900000000 }),
);
const TYP = "at+jwt";

function generate(): Record<string, unknown> {
  const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const jwk = publicKey.export({ format: "jwk" });
  const x = Buffer.from(String(jwk.x), "base64url");
  const y = Buffer.from(String(jwk.y), "base64url");
  const es = { kid: "es-1", privateKey };
  const seed = mldsa65GenerateSeed();
  const pq = { kid: "pq-1", seed };
  const tokens = [
    { form: "json", profile: "hybrid", token: signJwsJson(PAYLOAD, TYP, es, pq) },
    {
      form: "compact-es256",
      profile: "classic",
      token: signJwsCompact("ES256", PAYLOAD, TYP, { es }),
    },
    {
      form: "compact-mldsa65",
      profile: "pq",
      token: signJwsCompact("ML-DSA-65", PAYLOAD, TYP, { pq }),
    },
    { form: "compact-pqs", profile: "hybrid", token: signJwsCompactPqs(PAYLOAD, TYP, es, pq) },
  ];
  const ghe = ["xwing", "mlkem1024"].map((kemId) => {
    const kp = gheGenerateKeyPair(kemId);
    const plaintext = Buffer.from(`secreto generado por node para ${kemId}`);
    return {
      kem_id: kemId,
      context: "interop:node-to-java",
      plaintext_hex: toHexStr(plaintext),
      private_key_hex: toHexStr(kp.privateKey),
      envelope: gheSeal({
        kemId,
        recipientPublicKey: kp.publicKey,
        context: "interop:node-to-java",
        plaintext,
      }),
    };
  });
  return {
    generator: "node",
    note: "fixtures de interoperabilidad con claves de prueba efímeras (spec/PQ-PROFILES §13)",
    payload_b64u: b64uEncode(PAYLOAD),
    keys: {
      es: { kid: "es-1", x_hex: toHexStr(x), y_hex: toHexStr(y) },
      pq: { kid: "pq-1", public_hex: toHexStr(mldsa65KeyPairFromSeed(seed).publicKey) },
    },
    tokens,
    ghe1: ghe,
  };
}

function verifyFixture(fx: Record<string, unknown>): number {
  const keys = rec(fx["keys"]);
  const esK = rec(keys["es"]);
  const pqK = rec(keys["pq"]);
  const resolveKey = (kid: string): JwsVerifyKey | undefined => {
    if (kid === str(esK["kid"]))
      return { alg: "ES256", x: hex(esK["x_hex"]), y: hex(esK["y_hex"]) };
    if (kid === str(pqK["kid"])) return { alg: "ML-DSA-65", publicKey: hex(pqK["public_hex"]) };
    return undefined;
  };
  let n = 0;
  for (const t of arr(fx["tokens"]).map(rec)) {
    const r = verifyJws({ token: str(t["token"]), profile: str(t["profile"]), keys: resolveKey });
    expect(r.payloadB64).toBe(str(fx["payload_b64u"]));
    n++;
  }
  // un token híbrido válido exige las dos firmas: el mismo token bajo `hybrid` verifica ambas
  const json = arr(fx["tokens"])
    .map(rec)
    .find((t) => t["form"] === "json");
  if (json !== undefined) {
    const r = verifyJws({ token: str(json["token"]), profile: "hybrid", keys: resolveKey });
    expect(r.algorithms).toEqual(["ES256", "ML-DSA-65"]);
  }
  for (const g of arr(fx["ghe1"]).map(rec)) {
    const pt = gheOpen({
      envelope: str(g["envelope"]),
      recipientPrivateKey: hex(g["private_key_hex"]),
      context: str(g["context"]),
    });
    expect(toHexStr(pt)).toBe(str(g["plaintext_hex"]));
    n++;
  }
  return n;
}

function load(name: string): Record<string, unknown> {
  return rec(JSON.parse(readFileSync(resolve(CROSS, name), "utf8")));
}

describe("interop Node <-> Java (spec/vectors/pq/cross)", () => {
  if (process.env["GUARDIAN_WRITE_CROSS"] === "1") {
    it("escribe node.json", () => {
      mkdirSync(CROSS, { recursive: true });
      const fx = generate();
      expect(verifyFixture(fx)).toBeGreaterThan(0); // round trip propio antes de escribir
      writeFileSync(resolve(CROSS, "node.json"), JSON.stringify(fx, null, 2) + "\n");
    });
  }

  for (const name of ["node.json", "java.json"]) {
    it(`verifica y abre ${name}`, () => {
      expect(existsSync(resolve(CROSS, name)), `falta ${name}`).toBe(true);
      const fx = load(name);
      expect(fx["generator"]).toBe(name.replace(".json", ""));
      expect(verifyFixture(fx)).toBe(6); // 4 tokens + 2 sobres
    });
  }
});
