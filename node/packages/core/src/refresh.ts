// Refresh token (TOKENS §2): opaco, rota en cada uso y agrupado en familias.
// Patrón: repository (RefreshStore) con consumo ATÓMICO (`updateMany where usedAt is null`):
// leer y después escribir es una carrera. Si el consumo afecta 0 filas, se revoca la familia.
import { randomBytes } from "node:crypto";
import { b64uDecode, b64uEncode, lp, wipe } from "./bytes.js";
import { fail } from "./errors.js";
import type { KeyDeriver } from "./gkd.js";
import { hmacSha256 } from "./hkdf.js";

const PREFIX = "grt1_";

export function generateRefreshToken(): string {
  return PREFIX + b64uEncode(randomBytes(32));
}

export function checkRefreshTokenFormat(token: string): void {
  if (!token.startsWith(PREFIX)) fail("BAD_FORMAT");
  try {
    if (b64uDecode(token.slice(PREFIX.length)).length !== 32) fail("BAD_FORMAT");
  } catch {
    fail("BAD_FORMAT");
  }
}

/** `hash = b64u(HMAC(SK("refresh", v, []), LP(token)))`: lo único que se guarda. */
export function refreshTokenHash(
  ring: KeyDeriver,
  version: number,
  token: string,
  operation: "issue" | "validate" = "issue",
): string {
  checkRefreshTokenFormat(token);
  const key = ring.derive("refresh", version, [], operation);
  try {
    return b64uEncode(hmacSha256(key, lp(token)));
  } finally {
    wipe(key);
  }
}

export interface RefreshRecord {
  readonly family: string;
  /** Alta de la sesión (para el TTL absoluto). */
  readonly createdAt: number;
  /** Último uso (para el TTL de inactividad). */
  readonly lastUsedAt: number;
}

export interface RefreshStore {
  get(hash: string): Promise<RefreshRecord | undefined>;
  isFamilyRevoked(family: string): Promise<boolean>;
  /** `UPDATE … SET usedAt = now WHERE hash = ? AND usedAt IS NULL`; `true` si afectó una fila. */
  markUsed(hash: string, now: number): Promise<boolean>;
  revokeFamily(family: string): Promise<void>;
  insert(hash: string, record: RefreshRecord): Promise<void>;
}

export interface RotateOptions {
  readonly ring: KeyDeriver;
  readonly version: number;
  /** Versión con la que se hashea el token nuevo (default `version`); debe estar `active`. */
  readonly nextVersion?: number;
  readonly store: RefreshStore;
  readonly token: string;
  /** Token nuevo ya generado (con `generateRefreshToken`). */
  readonly nextToken: string;
  readonly now: number;
  readonly absoluteTtl: number;
  readonly idleTtl: number;
}

/**
 * Rota un refresh token. Orden de rechazo: formato, desconocido (`INVALID_TOKEN`), familia
 * revocada, TTL absoluto o de inactividad (`EXPIRED`) y, por último, reuso (`REUSE_DETECTED`).
 */
export async function rotateRefreshToken(opts: RotateOptions): Promise<void> {
  const hash = refreshTokenHash(opts.ring, opts.version, opts.token, "validate");
  const rec = await opts.store.get(hash);
  if (rec === undefined) return fail("INVALID_TOKEN");
  if (await opts.store.isFamilyRevoked(rec.family)) fail("FAMILY_REVOKED");
  if (opts.now - rec.createdAt >= opts.absoluteTtl || opts.now - rec.lastUsedAt >= opts.idleTtl) {
    fail("EXPIRED");
  }
  if (!(await opts.store.markUsed(hash, opts.now))) {
    await opts.store.revokeFamily(rec.family);
    return fail("REUSE_DETECTED");
  }
  const nextHash = refreshTokenHash(opts.ring, opts.nextVersion ?? opts.version, opts.nextToken);
  await opts.store.insert(nextHash, {
    family: rec.family,
    createdAt: rec.createdAt,
    lastUsedAt: opts.now,
  });
}

/** Store en memoria: la atomicidad de `markUsed` la da el event loop (sin await entre lectura y escritura). */
export class MemoryRefreshStore implements RefreshStore {
  readonly #tokens = new Map<string, RefreshRecord & { used: boolean }>();
  readonly #revoked = new Set<string>();

  get(hash: string): Promise<RefreshRecord | undefined> {
    const r = this.#tokens.get(hash);
    return Promise.resolve(r === undefined ? undefined : { ...r });
  }

  isFamilyRevoked(family: string): Promise<boolean> {
    return Promise.resolve(this.#revoked.has(family));
  }

  markUsed(hash: string): Promise<boolean> {
    const r = this.#tokens.get(hash);
    if (r === undefined || r.used) return Promise.resolve(false);
    r.used = true;
    return Promise.resolve(true);
  }

  revokeFamily(family: string): Promise<void> {
    this.#revoked.add(family);
    return Promise.resolve();
  }

  insert(hash: string, record: RefreshRecord): Promise<void> {
    this.#tokens.set(hash, { ...record, used: false });
    return Promise.resolve();
  }
}
