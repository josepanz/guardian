// AUDIT-CHAIN (spec/AUDIT-CHAIN.md). Patrón: hash chain con MAC con clave — cada evento liga el
// hash del anterior; por qué: editar, borrar o reordenar una fila intermedia rompe la cadena.
// Funciones puras: el almacén (DB) serializa los altas y aporta el último evento del ámbito.
import { concat, ctEqual, hasControl, lp, toHex, utf8, wipe } from "./bytes.js";
import { fail } from "./errors.js";
import { decVersion, type KeyDeriver } from "./gkd.js";
import { hmacSha256 } from "./hkdf.js";

export const AUDIT_CHAIN_GENESIS = "0".repeat(64);
export const AUDIT_OUTCOMES = ["success", "failure", "denied"] as const;
export type AuditOutcome = (typeof AUDIT_OUTCOMES)[number];

const MAX_FIELD_BYTES = 1024;
const MAX_DETAIL_ENTRIES = 16;
const MAX_DETAIL_VALUE_BYTES = 128;
const CODE = /^[A-Z][A-Z0-9_]{0,63}$/;
const DETAIL_KEY = /^[a-z][A-Za-z0-9]{0,31}$/;
const HEX64 = /^[0-9a-f]{64}$/;

/** Valor del detalle tipado de `ac2`: cadena, entero seguro o booleano. */
export type AuditDetailValue = string | number | boolean;

/** Campos de `ac2` (§2.1): código del catálogo, trace id y detalle tipado. */
export interface AuditChainV2 {
  readonly code: string;
  /** `""` si el evento no tiene traza. */
  readonly traceId: string;
  readonly detail: Readonly<Record<string, AuditDetailValue>>;
}

/** Campos que entran al MAC (§2). Sin `v2` el evento es `ac1` (los eventos viejos no cambian). */
export interface AuditChainEvent {
  readonly seq: number;
  /** Segundos Unix. */
  readonly at: number;
  readonly prevHex: string;
  readonly actor: string;
  readonly action: string;
  readonly resource: string;
  readonly outcome: AuditOutcome;
  readonly reason: string;
  readonly v2?: AuditChainV2 | undefined;
}

/** Evento ya sellado: lleva su hash y la versión de master key con la que se calculó. */
export interface SealedAuditEvent extends AuditChainEvent {
  readonly version: number;
  readonly hashHex: string;
}

export interface VerifyChainOptions {
  readonly ring: KeyDeriver;
  readonly scope: string;
  readonly events: readonly SealedAuditEvent[];
  /** 1 para la cadena completa. */
  readonly startSeq: number;
  /** Hash del evento `startSeq - 1`, o `AUDIT_CHAIN_GENESIS` si `startSeq = 1`. */
  readonly anchorHex: string;
}

function text(x: unknown, required: boolean): string {
  if (
    typeof x !== "string" ||
    (required && x === "") ||
    hasControl(x) ||
    utf8(x).length > MAX_FIELD_BYTES
  ) {
    return fail("BAD_FORMAT");
  }
  return x;
}

function int(x: unknown, min: number): number {
  if (typeof x !== "number" || !Number.isSafeInteger(x) || x < min) return fail("BAD_FORMAT");
  return x;
}

function hex64(x: unknown): string {
  if (typeof x !== "string" || !HEX64.test(x)) return fail("BAD_FORMAT");
  return x;
}

function isOutcome(x: unknown): x is AuditOutcome {
  return typeof x === "string" && (AUDIT_OUTCOMES as readonly string[]).includes(x);
}

/** Detalle tipado: entradas ordenadas por clave (bytes), cada una `LP(clave) ‖ LP(tag) ‖ LP(valor)`. */
function detailBytes(detail: unknown): Buffer {
  if (typeof detail !== "object" || detail === null || Array.isArray(detail))
    return fail("BAD_FORMAT");
  const keys = Object.keys(detail);
  if (keys.length > MAX_DETAIL_ENTRIES) return fail("BAD_FORMAT");
  keys.sort((a, b) => Buffer.compare(utf8(a), utf8(b)));
  const parts: Buffer[] = [];
  for (const key of keys) {
    if (!DETAIL_KEY.test(key)) return fail("BAD_FORMAT");
    const v = (detail as Record<string, unknown>)[key];
    let tag: string;
    let val: string;
    if (typeof v === "boolean") {
      tag = "b";
      val = v ? "true" : "false";
    } else if (typeof v === "number") {
      if (!Number.isSafeInteger(v)) return fail("BAD_FORMAT");
      tag = "i";
      val = String(v);
    } else if (typeof v === "string") {
      if (hasControl(v) || utf8(v).length > MAX_DETAIL_VALUE_BYTES) return fail("BAD_FORMAT");
      tag = "s";
      val = v;
    } else {
      return fail("BAD_FORMAT");
    }
    parts.push(lp(key), lp(tag), lp(val));
  }
  return concat(...parts);
}

function canon(e: AuditChainEvent): Buffer {
  hex64(e.prevHex);
  if (!isOutcome(e.outcome)) fail("BAD_FORMAT");
  const base = [
    lp(e.prevHex),
    lp(String(int(e.seq, 1))),
    lp(String(int(e.at, 0))),
    lp(text(e.actor, true)),
    lp(text(e.action, true)),
    lp(text(e.resource, false)),
    lp(e.outcome),
    lp(text(e.reason, false)),
  ];
  if (e.v2 === undefined) return concat(utf8("AC1"), ...base);
  if (typeof e.v2.code !== "string" || !CODE.test(e.v2.code)) fail("BAD_FORMAT");
  return concat(
    utf8("AC2"),
    ...base,
    lp(e.v2.code),
    lp(text(e.v2.traceId, false)),
    lp(detailBytes(e.v2.detail)),
  );
}

/** Hash de un evento con la versión `active` indicada (alta de un evento, §3). */
export function auditChainHash(
  ring: KeyDeriver,
  version: number,
  scope: string,
  event: AuditChainEvent,
): string {
  const c = canon(event);
  decVersion(version);
  const key = ring.derive("audit-chain", version, [scope], "issue");
  try {
    return toHex(hmacSha256(key, c));
  } finally {
    wipe(key);
  }
}

/** Verifica un tramo (§4); lanza `GuardianError` con el código del primer fallo. */
export function verifyAuditChain(o: VerifyChainOptions): { length: number; headHex: string } {
  hex64(o.anchorHex);
  let expectedSeq = o.startSeq;
  let prev = o.anchorHex;
  for (const ev of o.events) {
    hex64(ev.hashHex);
    const c = canon(ev);
    const state = o.ring.stateOf(ev.version);
    if (state === undefined) fail("UNKNOWN_VERSION");
    if (state === "retired") fail("VERSION_RETIRED");
    if (ev.seq !== expectedSeq) fail("SEQ_GAP");
    if (!ctEqual(ev.prevHex, prev)) fail("PREV_MISMATCH");
    const key = o.ring.derive("audit-chain", ev.version, [o.scope], "validate");
    try {
      if (!ctEqual(toHex(hmacSha256(key, c)), ev.hashHex)) fail("HASH_MISMATCH");
    } finally {
      wipe(key);
    }
    prev = ev.hashHex;
    expectedSeq += 1;
  }
  return { length: o.events.length, headHex: prev };
}
