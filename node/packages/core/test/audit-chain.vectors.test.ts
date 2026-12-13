import {
  auditChainHash,
  verifyAuditChain,
  type AuditChainEvent,
  type AuditOutcome,
  type SealedAuditEvent,
} from "../src/audit-chain.js";
import { KeyRing, type VersionState } from "../src/gkd.js";
import { arr, keyRingFor, num, rec, runVectors, str } from "./support/vectors.js";

function eventOf(r: Record<string, unknown>): AuditChainEvent {
  // ac2: la presencia de `code` en el vector es lo que lo distingue de un evento ac1.
  const v2 =
    "code" in r
      ? {
          code: r.code as string,
          traceId: (r.trace_id ?? "") as string,
          detail: (r.detail ?? {}) as Record<string, string | number | boolean>,
        }
      : undefined;
  return {
    ...(v2 === undefined ? {} : { v2 }),
    seq: r.seq as number,
    at: r.at as number,
    prevHex: r.prev_hex as string,
    actor: r.actor as string,
    action: r.action as string,
    resource: r.resource as string,
    outcome: r.outcome as AuditOutcome,
    reason: r.reason as string,
  };
}

runVectors("audit-chain.json", {
  "audit-chain-hash": (i) => {
    const version = num(i.version);
    const ring = KeyRing.fromRootHex(str(i.root_hex), {
      [String(version)]: str(i.state) as VersionState,
    });
    return {
      hash_hex: auditChainHash(ring, version, str(i.scope), eventOf(rec(i.event))),
    };
  },
  "audit-chain-verify": (i) => {
    const events: SealedAuditEvent[] = arr(i.events).map((e) => {
      const r = rec(e);
      return { ...eventOf(r), version: num(r.version), hashHex: r.hash_hex as string };
    });
    const res = verifyAuditChain({
      ring: keyRingFor(str(i.root_hex), i.versions),
      scope: str(i.scope),
      events,
      startSeq: num(i.start_seq),
      anchorHex: str(i.anchor_hex),
    });
    return { valid: true, length: res.length, head_hex: res.headHex };
  },
});
