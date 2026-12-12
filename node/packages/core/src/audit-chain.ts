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
const HEX64 = /^[0-9a-f]{64}$/;

/** Campos que entran al MAC (§2). */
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

function canon(e: AuditChainEvent): Buffer {
  hex64(e.prevHex);
  if (!isOutcome(e.outcome)) fail("BAD_FORMAT");
  return concat(
    utf8("AC1"),
    lp(e.prevHex),
    lp(String(int(e.seq, 1))),
    lp(String(int(e.at, 0))),
    lp(text(e.actor, true)),
    lp(text(e.action, true)),
    lp(text(e.resource, false)),
    lp(e.outcome),
    lp(text(e.reason, false)),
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
