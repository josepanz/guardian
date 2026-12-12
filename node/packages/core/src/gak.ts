// GAK-1: API key derivada y rotable (spec/GAK-1.md).
// Patrón: chain of responsibility — la validación recorre capas de la más barata a la más cara
// y se detiene en la primera que falla. Por qué: descartar typos y keys ajenas sin tocar la DB.
import { randomBytes } from "node:crypto";
import {
  b62Encode,
  b62ToBigInt,
  b62ToBytes,
  crc32,
  ctEqual,
  lp,
  toHex,
  u32be,
  utf8,
  wipe,
} from "./bytes.js";
import { fail } from "./errors.js";
import { checkSegment, type KeyDeriver } from "./gkd.js";
import { hmacSha256 } from "./hkdf.js";

export const DEFAULT_API_KEY_PREFIX = "gdn";

export interface ApiKeyParts {
  readonly prefix: string;
  readonly env: string;
  readonly kid: string;
  readonly secret: string;
  readonly check: string;
}

export interface ApiKeyDerivation {
  readonly version: number;
  readonly tenant: string;
  readonly client: string;
  readonly generation: number;
}

function generationSegment(g: number): string {
  if (!Number.isInteger(g) || g < 1) return fail("INVALID_GENERATION");
  return String(g);
}

function derivedSecret(
  ring: KeyDeriver,
  d: ApiKeyDerivation,
  kid: string,
  env: string,
  operation: "issue" | "validate",
): { secret: string; sk: Buffer } {
  const segs = [
    `tenant:${d.tenant}`,
    `client:${d.client}`,
    `gen:${generationSegment(d.generation)}`,
  ];
  const sk = ring.derive("apikey", d.version, segs, operation);
  const mac = hmacSha256(sk, utf8("gak1"), lp(kid), lp(env));
  return { secret: b62Encode(mac, 43), sk };
}

function crcOf(body: string): string {
  return b62Encode(u32be(crc32(utf8(body))), 6);
}

export interface GeneratedApiKey {
  /** La key completa: mostrarla UNA vez al usuario; no se guarda. */
  readonly key: string;
  readonly kid: string;
  /** Últimos 4 caracteres, para mostrar en la consola. */
  readonly hint: string;
  toString(): string;
  toJSON(): object;
}

function wrapGenerated(key: string, kid: string): GeneratedApiKey {
  return {
    key,
    kid,
    hint: key.slice(-4),
    toString: () => `ApiKey(kid=${kid}, hint=${key.slice(-4)})`,
    toJSON: () => ({ kid, hint: key.slice(-4) }),
  };
}

export interface GenerateApiKeyOptions extends ApiKeyDerivation {
  readonly prefix?: string;
  readonly env: string;
}

/** Variante determinista con `kid` inyectado: solo para vectores (no se reexporta). */
export function generateApiKeyWithKid(
  ring: KeyDeriver,
  opts: GenerateApiKeyOptions,
  kidBytes: Uint8Array,
): { sk: string; kid: string; secret: string; crc: string; key: string } {
  const prefix = opts.prefix ?? DEFAULT_API_KEY_PREFIX;
  if (!/^[a-z]{2,8}$/.test(prefix)) fail("BAD_PREFIX");
  if (!/^[a-z0-9]{2,8}$/.test(opts.env)) fail("BAD_ENV");
  if (kidBytes.length !== 12) fail("BAD_KID");
  const kid = b62Encode(kidBytes, 17);
  checkSegment(`tenant:${opts.tenant}`);
  checkSegment(`client:${opts.client}`);
  const { secret, sk } = derivedSecret(ring, opts, kid, opts.env, "issue");
  const body = `${prefix}_${opts.env}_${kid}_${secret}`;
  const crc = crcOf(body);
  const out = { sk: toHex(sk), kid, secret, crc, key: `${body}_${crc}` };
  wipe(sk);
  return out;
}

/** Genera una API key derivada con un `kid` aleatorio (CSPRNG). Solo versiones `active`. */
export function generateApiKey(ring: KeyDeriver, opts: GenerateApiKeyOptions): GeneratedApiKey {
  const r = generateApiKeyWithKid(ring, opts, randomBytes(12));
  return wrapGenerated(r.key, r.kid);
}

/**
 * Re-emite la key de un `kid` existente en la generación indicada (rotación: mismo `kid`,
 * `generation++`). Es la misma derivación de §2 con el `kid` ya registrado; no guarda nada.
 */
export function deriveApiKey(
  ring: KeyDeriver,
  opts: GenerateApiKeyOptions,
  kid: string,
): GeneratedApiKey {
  if (!/^[0-9A-Za-z]{17}$/.test(kid)) return fail("BAD_KID");
  const r = generateApiKeyWithKid(ring, opts, b62ToBytes(kid, 12));
  return wrapGenerated(r.key, r.kid);
}

/**
 * Recalcula el `secret` b62 (43 caracteres) de una generación y un `kid` ya registrados, con
 * operación `validate` (acepta versiones `active` y `verify-only`). Lo usa el servidor para derivar
 * la clave HMAC de GRS-1 de una credencial GAK-1 (`apiKeySigningKey`); nunca se persiste.
 */
export function deriveApiKeySecret(
  ring: KeyDeriver,
  derivation: ApiKeyDerivation,
  kid: string,
  env: string,
): string {
  const { secret, sk } = derivedSecret(ring, derivation, kid, env, "validate");
  wipe(sk);
  return secret;
}

/** Capas 1-2 (§4): formato y CRC; con `prefix` esperado también capa 3. */
export function parseApiKey(key: unknown, expectedPrefix?: string): ApiKeyParts {
  const parts = typeof key === "string" ? key.split("_") : [];
  if (parts.length !== 5) return fail("BAD_FORMAT");
  const [prefix, env, kid, secret, check] = parts as [string, string, string, string, string];
  if (
    !/^[a-z]{2,8}$/.test(prefix) ||
    !/^[a-z0-9]{2,8}$/.test(env) ||
    !/^[0-9A-Za-z]{17}$/.test(kid) ||
    !/^[0-9A-Za-z]{43}$/.test(secret) ||
    !/^[0-9A-Za-z]{6}$/.test(check)
  ) {
    return fail("BAD_FORMAT");
  }
  if (b62ToBigInt(kid) >= 1n << 96n || b62ToBigInt(secret) >= 1n << 256n) fail("BAD_FORMAT");
  const expected = crcOf(`${prefix}_${env}_${kid}_${secret}`);
  if (!ctEqual(expected, check)) fail("BAD_CRC");
  if (expectedPrefix !== undefined && prefix !== expectedPrefix) fail("PREFIX_MISMATCH");
  return { prefix, env, kid, secret, check };
}

/** Modo importado (§3.2): HMAC con clave de la credencial completa (UTF-8). */
export function importedKeyLookup(
  ring: KeyDeriver,
  version: number,
  credential: string,
): { lookup: Buffer; sk: Buffer } {
  const sk = ring.derive("apikey-lookup", version, [], "issue");
  return { lookup: hmacSha256(sk, utf8(credential)), sk };
}

export interface ApiKeyRecord {
  readonly kid: string;
  readonly env: string;
  /** Versión de la master key con la que se derivó. */
  readonly version: number;
  readonly tenant: string;
  readonly client: string;
  readonly generation: number;
  readonly status: string;
  /** Segundos Unix o `null`. */
  readonly expiresAt: number | null;
  readonly graceUntil: number | null;
}

/** Registro de keys (capa 5): la implementación real consulta la DB, con caché LRU de ≤ 60 s. */
export interface ApiKeyRegistry {
  find(kid: string): Promise<ApiKeyRecord | undefined> | ApiKeyRecord | undefined;
}

export interface ValidateApiKeyOptions {
  readonly ring: KeyDeriver;
  readonly registry: ApiKeyRegistry;
  readonly prefix?: string;
  readonly key: string;
  /** Segundos Unix. */
  readonly now: number;
}

export interface ApiKeyValidation {
  readonly valid: true;
  /** Generación con la que coincidió (`g` o `g-1` dentro de la gracia). */
  readonly generation: number;
  readonly record: ApiKeyRecord;
}

/**
 * Validación en capas (§4). Todos los rechazos son errores con código para logs internos; hacia
 * afuera el llamador DEBE responder un 401 genérico sin distinguir el motivo. Nunca loguear la key.
 */
export async function validateApiKey(opts: ValidateApiKeyOptions): Promise<ApiKeyValidation> {
  const parts = parseApiKey(opts.key, opts.prefix ?? DEFAULT_API_KEY_PREFIX);
  const rec = await opts.registry.find(parts.kid);
  if (rec?.kid !== parts.kid) {
    return fail("KID_NOT_FOUND");
  }
  if (parts.env !== rec.env) fail("ENV_MISMATCH");
  if (rec.status === "revoked") fail("KEY_REVOKED");
  if (rec.status !== "active") fail("KEY_INACTIVE");
  if (rec.expiresAt !== null && opts.now >= rec.expiresAt) fail("KEY_EXPIRED");
  const state = opts.ring.stateOf(rec.version);
  if (state === undefined) fail("UNKNOWN_VERSION");
  if (state === "retired") fail("VERSION_RETIRED");

  const g = rec.generation;
  const cur = derivedSecret(opts.ring, rec, parts.kid, parts.env, "validate");
  wipe(cur.sk);
  let prev: string | undefined;
  if (g > 1 && rec.graceUntil !== null) {
    // se calcula siempre que exista graceUntil, para no filtrar por tiempo cuál coincidió
    const p = derivedSecret(
      opts.ring,
      { ...rec, generation: g - 1 },
      parts.kid,
      parts.env,
      "validate",
    );
    wipe(p.sk);
    prev = p.secret;
  }
  const matchesCur = ctEqual(cur.secret, parts.secret);
  const matchesPrev = prev !== undefined && ctEqual(prev, parts.secret);
  if (matchesCur) return { valid: true, generation: g, record: rec };
  if (matchesPrev && rec.graceUntil !== null) {
    if (opts.now < rec.graceUntil) return { valid: true, generation: g - 1, record: rec };
    return fail("GENERATION_EXPIRED");
  }
  return fail("INVALID_SECRET");
}
