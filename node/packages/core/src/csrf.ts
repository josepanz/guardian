// CSRF por doble envío firmado y chequeo de Origin (TOKENS §4).
// `csrf = b64u(rand16) "." b64u(HMAC(SK("csrf", v, []), LP(sid) ‖ rand16))`, ligado a la sesión.
import { randomBytes } from "node:crypto";
import { b64uDecode, b64uEncode, ctEqual, lp, wipe } from "./bytes.js";
import { fail } from "./errors.js";
import type { KeyDeriver } from "./gkd.js";
import { hmacSha256 } from "./hkdf.js";

/** Emisión con `rand` inyectado: solo para vectores (no se reexporta). */
export function issueCsrfTokenWithRand(
  ring: KeyDeriver,
  version: number,
  sid: string,
  rand: Uint8Array,
): string {
  if (rand.length !== 16 || sid === "") return fail("INVALID_PARAMS");
  const key = ring.derive("csrf", version, [], "issue");
  try {
    return `${b64uEncode(rand)}.${b64uEncode(hmacSha256(key, lp(sid), rand))}`;
  } finally {
    wipe(key);
  }
}

export function issueCsrfToken(ring: KeyDeriver, version: number, sid: string): string {
  return issueCsrfTokenWithRand(ring, version, sid, randomBytes(16));
}

/**
 * Verifica contra todas las versiones `active` o `verify-only` (el token no lleva versión).
 * Recorre todas sin salir en la primera coincidencia.
 */
export function verifyCsrfToken(
  ring: KeyDeriver,
  versions: readonly number[],
  token: string,
  sid: string,
): void {
  const parts = token.split(".");
  const [r, m] = parts;
  if (parts.length !== 2 || r === undefined || m === undefined) return fail("BAD_FORMAT");
  let rand: Buffer;
  let mac: Buffer;
  try {
    rand = b64uDecode(r);
    mac = b64uDecode(m);
  } catch {
    return fail("BAD_FORMAT");
  }
  if (rand.length !== 16 || mac.length !== 32) fail("BAD_FORMAT");
  let ok = false;
  for (const v of versions) {
    const st = ring.stateOf(v);
    if (st !== "active" && st !== "verify-only") continue;
    const key = ring.derive("csrf", v, [], "validate");
    ok = ctEqual(hmacSha256(key, lp(sid), rand), mac) || ok;
    wipe(key);
  }
  if (!ok) fail("INVALID_CSRF");
}

export interface OriginCheck {
  readonly origin?: string | null | undefined;
  readonly allowedOrigins: readonly string[];
  readonly secFetchSite?: string | null | undefined;
}

/** `Origin` exacto en la allowlist; sin `Origin`, solo `Sec-Fetch-Site: same-origin`. */
export function checkOrigin(c: OriginCheck): void {
  if (c.origin !== undefined && c.origin !== null) {
    if (c.allowedOrigins.includes(c.origin)) return;
    return fail("ORIGIN_DENIED");
  }
  if (c.secFetchSite === "same-origin") return;
  fail("ORIGIN_MISSING");
}
