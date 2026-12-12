import { expect } from "vitest";
import {
  deriveApiKey,
  generateApiKeyWithKid,
  importedKeyLookup,
  parseApiKey,
  validateApiKey,
} from "../src/gak.js";
import { KeyRing } from "../src/gkd.js";
import { hex, num, optNum, optStr, rec, runVectors, str, toHexStr } from "./support/vectors.js";

const active = (rootHex: string, version: number): KeyRing =>
  KeyRing.fromRootHex(rootHex, { [String(version)]: "active" });

runVectors("gak1.json", {
  "gak1-generate": (i) => {
    const version = num(i.version);
    const opts = {
      version,
      prefix: str(i.prefix),
      env: str(i.env),
      tenant: str(i.tenant),
      client: str(i.client),
      generation: num(i.generation),
    };
    const ring = active(str(i.root_hex), version);
    const r = generateApiKeyWithKid(ring, opts, hex(i.kid_hex));
    // La rotación re-emite el mismo kid en otra generación: con la misma generación es idéntica.
    expect(deriveApiKey(ring, opts, r.kid).key).toBe(r.key);
    return { sk_hex: r.sk, kid: r.kid, secret: r.secret, crc: r.crc, key: r.key };
  },
  "gak1-parse": (i) => ({ ...parseApiKey(i.key, optStr(i.prefix)) }),
  "gak1-lookup": (i) => {
    const version = num(i.version);
    const { lookup, sk } = importedKeyLookup(
      active(str(i.root_hex), version),
      version,
      str(i.credential),
    );
    return { sk_hex: toHexStr(sk), lookup_hex: toHexStr(lookup) };
  },
  "gak1-validate": async (i) => {
    const r = rec(i.record);
    const version = num(r.version);
    const ring = KeyRing.fromRootHex(str(i.root_hex), {
      [String(version)]: str(r.master_key_state) as "active",
    });
    const record = {
      kid: str(r.kid),
      env: str(r.env),
      version,
      tenant: str(r.tenant),
      client: str(r.client),
      generation: num(r.generation),
      status: str(r.status),
      expiresAt: optNum(r.expires_at) ?? null,
      graceUntil: optNum(r.grace_until) ?? null,
    };
    const res = await validateApiKey({
      ring,
      registry: { find: (kid) => (kid === record.kid ? record : undefined) },
      prefix: str(i.prefix),
      key: str(i.key),
      now: num(i.now),
    });
    return { valid: res.valid, generation: res.generation };
  },
});
