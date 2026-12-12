// OTP (spec/OTP.md): HOTP/TOTP (RFC 4226/6238), OTP por email/SMS y códigos de recuperación.
// Patrón: funciones puras con reloj y aleatoriedad inyectados donde hace falta; los códigos se
// comparan en tiempo constante y los de recuperación se guardan con Argon2id (PHC).
import { createHmac, randomBytes } from "node:crypto";
import { argon2idHash, argon2idVerify } from "./argon.js";
import { b64uEncode, ctEqual, lp, utf8, wipe } from "./bytes.js";
import { fail } from "./errors.js";
import type { KeyDeriver } from "./gkd.js";
import { hmacSha256 } from "./hkdf.js";

export type OtpHashAlgorithm = "SHA1" | "SHA256" | "SHA512";
const HMAC_NAME: Readonly<Record<OtpHashAlgorithm, string>> = {
  SHA1: "sha1",
  SHA256: "sha256",
  SHA512: "sha512",
};

export interface HotpOptions {
  readonly digits: 6 | 8;
  readonly algorithm: OtpHashAlgorithm;
}

export function hotp(secret: Uint8Array, counter: number, opts: HotpOptions): string {
  const { algorithm } = opts;
  const digits: number = opts.digits; // ancho: la guarda protege también a llamadas desde JS
  if (
    (digits !== 6 && digits !== 8) ||
    !Object.hasOwn(HMAC_NAME, algorithm) ||
    secret.length < 16 ||
    !Number.isSafeInteger(counter) ||
    counter < 0
  ) {
    return fail("INVALID_PARAMS");
  }
  const c = Buffer.alloc(8);
  c.writeBigUInt64BE(BigInt(counter));
  const mac = createHmac(HMAC_NAME[algorithm], secret).update(c).digest();
  const off = (mac[mac.length - 1] ?? 0) & 0x0f;
  const bin = mac.readUInt32BE(off) & 0x7fffffff;
  return String(bin % 10 ** digits).padStart(digits, "0");
}

export interface TotpOptions extends HotpOptions {
  /** Paso en segundos (default 30). */
  readonly period?: number;
}

export function totpStep(timeSeconds: number, period = 30): number {
  if (
    !Number.isSafeInteger(timeSeconds) ||
    timeSeconds < 0 ||
    !Number.isInteger(period) ||
    period < 1
  ) {
    return fail("INVALID_PARAMS");
  }
  return Math.floor(timeSeconds / period);
}

export function totp(
  secret: Uint8Array,
  timeSeconds: number,
  opts: TotpOptions,
): { step: number; code: string } {
  const step = totpStep(timeSeconds, opts.period ?? 30);
  return { step, code: hotp(secret, step, opts) };
}

export interface TotpValidateOptions extends TotpOptions {
  readonly code: string;
  /** Segundos Unix. */
  readonly now: number;
  /** Pasos de tolerancia a cada lado (default 1). */
  readonly window?: number;
  /** Último paso aceptado de este factor, si hubo. */
  readonly lastUsedStep?: number | undefined;
}

/**
 * Valida un TOTP (§2.1). Compara TODOS los candidatos en tiempo constante. El llamador debe
 * persistir `step` como `lastUsedStep` de forma atómica con la aceptación.
 */
export function validateTotp(secret: Uint8Array, opts: TotpValidateOptions): { step: number } {
  if (!new RegExp(`^[0-9]{${String(opts.digits)}}$`).test(opts.code))
    return fail("INVALID_CODE_FORMAT");
  const cur = totpStep(opts.now, opts.period ?? 30);
  const window = opts.window ?? 1;
  let matched: number | undefined;
  for (let s = Math.max(cur - window, 0); s <= cur + window; s++) {
    if (ctEqual(hotp(secret, s, opts), opts.code)) matched = s;
  }
  if (matched === undefined) return fail("INVALID_CODE");
  if (opts.lastUsedStep !== undefined && matched <= opts.lastUsedStep) fail("REPLAYED_STEP");
  return { step: matched };
}

// ------------------------------------------------------------------ OTP por email / SMS

export const OTP_TTL_SECONDS = 300;
export const OTP_MAX_ATTEMPTS = 5;
export const OTP_RESEND_COOLDOWN_SECONDS = 60;

/** `hash = b64u(HMAC(SK("otp", v, []), LP(challengeId) ‖ LP(code)))`. */
export function otpHash(
  ring: KeyDeriver,
  version: number,
  challengeId: string,
  code: string,
): string {
  const key = ring.derive("otp", version, [], "issue");
  try {
    return b64uEncode(hmacSha256(key, lp(challengeId), lp(code)));
  } finally {
    wipe(key);
  }
}

/** Rejection sampling sobre un flujo de u32 (sin sesgo de módulo). Solo para vectores. */
export function codeFromU32Stream(
  digits: number,
  stream: Iterable<number>,
): { code: string; consumed: number } {
  if (!Number.isInteger(digits) || digits < 6 || digits > 8) return fail("INVALID_PARAMS");
  const mod = 10 ** digits;
  const limit = Math.floor(2 ** 32 / mod) * mod;
  let n = 0;
  for (const r of stream) {
    n++;
    if (r < limit) return { code: String(r % mod).padStart(digits, "0"), consumed: n };
  }
  return fail("RANDOM_EXHAUSTED");
}

function* csprngU32(): Generator<number> {
  for (;;) yield randomBytes(4).readUInt32BE(0);
}

/** Código numérico uniforme de 6 a 8 dígitos desde CSPRNG. */
export function generateOtpCode(digits = 6): string {
  return codeFromU32Stream(digits, csprngU32()).code;
}

export interface OtpChallengeState {
  readonly hash: string;
  readonly expiresAt: number;
  readonly attempts: number;
  readonly maxAttempts: number;
  readonly consumed: boolean;
}

export interface CheckOtpOptions {
  readonly ring: KeyDeriver;
  readonly version: number;
  readonly challengeId: string;
  readonly code: string;
  readonly state: OtpChallengeState;
  readonly now: number;
}

/**
 * Verificación (§3, orden fijo): consumido, intentos agotados (aun con el código correcto),
 * vencido y, por último, el hash en tiempo constante. El llamador incrementa `attempts` si falla
 * y marca el desafío consumido de forma atómica si pasa.
 */
export function checkOtp(opts: CheckOtpOptions): void {
  const st = opts.state;
  if (st.consumed) fail("ALREADY_USED");
  if (st.attempts >= st.maxAttempts) fail("TOO_MANY_ATTEMPTS");
  if (opts.now >= st.expiresAt) fail("EXPIRED");
  const h = otpHash(opts.ring, opts.version, opts.challengeId, opts.code);
  if (!ctEqual(h, st.hash)) fail("INVALID_CODE");
}

export function checkResendAllowed(
  lastSentAt: number,
  now: number,
  cooldown = OTP_RESEND_COOLDOWN_SECONDS,
): void {
  if (now - lastSentAt < cooldown) fail("COOLDOWN_ACTIVE");
}

// ------------------------------------------------------------------ códigos de recuperación

const RC_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
export const RECOVERY_CODE_COUNT = 10;

/** Código `XXXXX-XXXXX` desde 10 bytes dados (solo para vectores; la API pública usa CSPRNG). */
export function recoveryCodeFromBytes(raw: Uint8Array): string {
  if (raw.length !== 10) return fail("INVALID_PARAMS");
  const c = Array.from(raw, (b) => RC_ALPHABET.charAt(b & 31)).join("");
  return `${c.slice(0, 5)}-${c.slice(5)}`;
}

export function generateRecoveryCode(): string {
  return recoveryCodeFromBytes(randomBytes(10));
}

/** Los 10 códigos de un usuario (se muestran una sola vez). */
export function generateRecoveryCodes(): string[] {
  return Array.from({ length: RECOVERY_CODE_COUNT }, generateRecoveryCode);
}

export function normalizeRecoveryCode(code: string): string {
  const n = code.replaceAll("-", "").replaceAll(" ", "").toUpperCase();
  if (!/^[0-9A-HJKMNP-TV-Z]{10}$/.test(n)) return fail("INVALID_CODE_FORMAT");
  return n;
}

/** Hash Argon2id con sal inyectada (solo vectores); devuelve el string PHC. */
export async function hashRecoveryCodeWithSalt(code: string, salt: Uint8Array): Promise<string> {
  const n = normalizeRecoveryCode(code);
  if (salt.length !== 16) return fail("INVALID_PARAMS");
  return argon2idHash(utf8(n), { outputLen: 32, salt: Buffer.from(salt) });
}

/** Hash Argon2id (m = 19456 KiB, t = 2, p = 1) con sal de 16 bytes de CSPRNG. */
export function hashRecoveryCode(code: string): Promise<string> {
  return hashRecoveryCodeWithSalt(code, randomBytes(16));
}

/** Verifica un código presentado contra su PHC. Un formato inválido es simplemente `false`. */
export async function verifyRecoveryCode(phc: string, code: string): Promise<boolean> {
  let n: string;
  try {
    n = normalizeRecoveryCode(code);
  } catch {
    return false;
  }
  try {
    return await argon2idVerify(phc, utf8(n));
  } catch {
    return false;
  }
}

/** Hash en hex del PHC (la parte final en base64 sin padding): útil para vectores. */
export function phcHashHex(phc: string): string {
  const last = phc.split("$").pop() ?? "";
  return Buffer.from(last, "base64").toString("hex");
}
