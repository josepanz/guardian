// GCT-1: token de captcha de un solo uso (spec/GCT-1.md).
// Patrón: token firmado con HMAC + store de canje atómico (strategy). Verificación en orden
// fijo: nada del payload se usa antes de verificar el MAC salvo `v` y `sid` (para derivar la clave).
import { b64uDecode, b64uEncode, concat, ctEqual, isInt, lp, toHex, utf8, wipe } from "./bytes.js";
import { fail, GuardianError } from "./errors.js";
import type { KeyDeriver } from "./gkd.js";
import { hmacSha256 } from "./hkdf.js";
import { isJsonObject, parseStrictJsonBytes, type JsonObject } from "./json.js";

/** Campo de texto del payload; cualquier otro tipo es un payload inválido (fallo cerrado). */
function strField(o: JsonObject, key: string): string {
  const v = o[key];
  return typeof v === "string" ? v : fail("BAD_PAYLOAD");
}

/** Campo entero del payload (un `1.0` o un string no lo son). */
function intField(o: JsonObject, key: string): number {
  const v = o[key];
  return isInt(v) ? v : fail("BAD_PAYLOAD");
}

export const GCT_FIELDS = [
  "v",
  "sid",
  "cid",
  "kind",
  "lvl",
  "act",
  "host",
  "ipH",
  "iat",
  "exp",
] as const;
export const GCT_MAX_TTL_SECONDS = 600;
/** Único campo opcional del payload: va al final y solo si el integrador lo envió. */
export const GCT_CDATA_FIELD = "cdata";
export const GCT_CDATA_MAX = 255;
export const GCT_IAT_SKEW_SECONDS = 60;

export interface CaptchaPayload {
  readonly v: number;
  readonly sid: string;
  readonly cid: string;
  readonly kind: string;
  readonly lvl: number;
  readonly act: string;
  readonly host: string;
  /** `""` sin ligadura de IP. */
  readonly ipH: string;
  readonly iat: number;
  readonly exp: number;
  /** Dato del integrador (1 a 255 caracteres); ausente en los tokens sin él. */
  readonly cdata?: string;
}

function utcDate(ts: number): string {
  const d = new Date(ts * 1000);
  if (Number.isNaN(d.getTime())) return fail("BAD_PAYLOAD");
  return d.toISOString().slice(0, 10);
}

/** `ipH = b64u(HMAC(SK("captcha", v, ["scope:ip"]), LP(ip) ‖ LP(yyyy-mm-dd))[0..16])`. */
export function ipHash(ring: KeyDeriver, version: number, ip: string, date: string): string {
  const key = ring.derive("captcha", version, ["scope:ip"], "issue");
  try {
    return b64uEncode(hmacSha256(key, lp(ip), lp(date)).subarray(0, 16));
  } finally {
    wipe(key);
  }
}

/** `ipH` para un token con `iat`: usa el día UTC de `iat`. */
export function ipHashForIat(ring: KeyDeriver, version: number, ip: string, iat: number): string {
  return ipHash(ring, version, ip, utcDate(iat));
}

/** Serializa y firma un payload dado como registro; valida claves exactas y orden (emisor). */
export function issueFromRecord(
  ring: KeyDeriver,
  payload: Readonly<Record<string, unknown>>,
): { payloadJson: string; keyHex: string; token: string } {
  const keys = Object.keys(payload);
  if (keys.length !== GCT_FIELDS.length || keys.some((k, i) => k !== GCT_FIELDS[i])) {
    fail("BAD_PAYLOAD");
  }
  return sign(ring, payload);
}

function sign(
  ring: KeyDeriver,
  payload: Readonly<Record<string, unknown>>,
): { payloadJson: string; keyHex: string; token: string } {
  const { v, sid } = payload;
  if (!isInt(v) || typeof sid !== "string") return fail("BAD_PAYLOAD");
  const payloadJson = JSON.stringify(payload);
  const pb = b64uEncode(utf8(payloadJson));
  const key = ring.derive("captcha", v, [`site:${sid}`], "issue");
  try {
    const mac = hmacSha256(key, utf8("gct1."), utf8(pb));
    return { payloadJson, keyHex: toHex(key), token: `gct1.${pb}.${b64uEncode(mac)}` };
  } finally {
    wipe(key);
  }
}

/** Emite un token. Valida tipos y TTL (≤ 600 s) además del orden canónico de campos. */
export function issueCaptchaToken(ring: KeyDeriver, payload: CaptchaPayload): string {
  if (payload.exp <= payload.iat || payload.exp - payload.iat > GCT_MAX_TTL_SECONDS) {
    fail("INVALID_TTL");
  }
  if (payload.cid === "") fail("BAD_PAYLOAD");
  const ordered: Record<string, unknown> = {};
  for (const f of GCT_FIELDS) ordered[f] = payload[f];
  const { cdata } = payload;
  if (cdata === undefined) return issueFromRecord(ring, ordered).token;
  if (!isCdata(cdata)) fail("BAD_PAYLOAD");
  ordered[GCT_CDATA_FIELD] = cdata;
  return sign(ring, ordered).token;
}

export interface VerifyCaptchaOptions {
  readonly token: string;
  /** Sitio que canjea. */
  readonly expectedSite: string;
  readonly expectedHost?: string | undefined;
  /** IP del cliente si el servidor la conoce (forma textual canónica). */
  readonly ip?: string | undefined;
  /** Segundos Unix. */
  readonly now: number;
}

const isCdata = (v: unknown): v is string =>
  typeof v === "string" && v.length > 0 && v.length <= GCT_CDATA_MAX;

export function verifyCaptchaToken(ring: KeyDeriver, opts: VerifyCaptchaOptions): CaptchaPayload {
  const parts = opts.token.split(".");
  const [tag, payloadB64, macB64] = parts;
  if (parts.length !== 3 || tag !== "gct1" || payloadB64 === undefined || macB64 === undefined) {
    return fail("BAD_FORMAT");
  }
  const payloadBytes = b64uDecode(payloadB64);
  const mac = b64uDecode(macB64);
  const p = parseStrictJsonBytes(payloadBytes);
  if (!isJsonObject(p) || !isInt(p.v) || typeof p.sid !== "string") return fail("BAD_PAYLOAD");
  const version = p.v;
  const st = ring.stateOf(version);
  if (st === undefined) fail("UNKNOWN_VERSION");
  if (st === "retired") fail("VERSION_RETIRED");
  const key = ring.derive("captcha", version, [`site:${p.sid}`], "validate");
  let macOk: boolean;
  try {
    macOk = ctEqual(hmacSha256(key, concat(utf8("gct1."), utf8(payloadB64))), mac);
  } finally {
    wipe(key);
  }
  if (!macOk) fail("INVALID_MAC");

  const names = Object.keys(p);
  const { cdata } = p;
  const expected = GCT_FIELDS.length + (cdata === undefined ? 0 : 1);
  if (names.length !== expected || !GCT_FIELDS.every((f) => names.includes(f))) {
    return fail("BAD_PAYLOAD");
  }
  if (cdata !== undefined && !isCdata(cdata)) return fail("BAD_PAYLOAD");
  const payload: CaptchaPayload = {
    v: version,
    sid: strField(p, "sid"),
    cid: strField(p, "cid"),
    kind: strField(p, "kind"),
    lvl: intField(p, "lvl"),
    act: strField(p, "act"),
    host: strField(p, "host"),
    ipH: strField(p, "ipH"),
    iat: intField(p, "iat"),
    exp: intField(p, "exp"),
    ...(cdata === undefined ? {} : { cdata }),
  };
  if (payload.cid === "") return fail("BAD_PAYLOAD");
  if (payload.sid !== opts.expectedSite) fail("SITE_MISMATCH");
  if (payload.exp <= payload.iat || payload.exp - payload.iat > GCT_MAX_TTL_SECONDS) {
    fail("INVALID_TTL");
  }
  if (opts.now >= payload.exp) fail("EXPIRED");
  if (payload.iat > opts.now + GCT_IAT_SKEW_SECONDS) fail("NOT_YET_VALID");
  if (opts.expectedHost !== undefined && payload.host !== opts.expectedHost) fail("HOST_MISMATCH");
  if (opts.ip !== undefined) {
    const want = ipHashForIat(ring, payload.v, opts.ip, payload.iat);
    if (payload.ipH === "" || !ctEqual(want, payload.ipH)) fail("IP_MISMATCH");
  }
  return payload;
}

/** Store de canje: inserta `cid` de forma atómica. `true` si es la primera vez. */
export interface RedemptionStore {
  redeem(cid: string, expiresAt: number): Promise<boolean>;
}

export class MemoryRedemptionStore implements RedemptionStore {
  readonly #seen = new Map<string, number>();

  constructor(private readonly clock: () => number) {}

  redeem(cid: string, expiresAt: number): Promise<boolean> {
    const now = this.clock();
    for (const [k, exp] of this.#seen) if (exp <= now) this.#seen.delete(k);
    if (this.#seen.has(cid)) return Promise.resolve(false);
    this.#seen.set(cid, expiresAt);
    return Promise.resolve(true);
  }
}

/** Verifica y canjea (un solo uso). Un store caído rechaza (fallo cerrado). */
export async function redeemCaptchaToken(
  ring: KeyDeriver,
  store: RedemptionStore,
  opts: VerifyCaptchaOptions,
): Promise<CaptchaPayload> {
  const payload = verifyCaptchaToken(ring, opts);
  let fresh: boolean;
  try {
    fresh = await store.redeem(payload.cid, payload.exp);
  } catch (cause) {
    throw new GuardianError("STORE_UNAVAILABLE", { cause });
  }
  if (!fresh) fail("REPLAYED_CID");
  return payload;
}
