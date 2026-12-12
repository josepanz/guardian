// Auditoría de operaciones con claves (GKB-1 §4, crypto.md regla 6). Patrón: observer — el core
// emite eventos; el destino (cadena `audit-chain`, log, DB) lo aporta el consumidor.
// Los eventos NUNCA incluyen material de clave: solo el KCV y el motivo.

export type AuditAction =
  | "generate"
  | "import"
  | "export"
  | "rotate"
  | "destroy"
  | "wrap"
  | "unwrap"
  | "use"
  | "reject"
  | "split"
  | "combine"
  | "verify-kcv";

export interface AuditEvent {
  readonly action: AuditAction;
  readonly actor: string;
  readonly kid?: string;
  readonly kcv?: string;
  readonly reason?: string;
  /** Segundos Unix. */
  readonly at: number;
}

export interface AuditSink {
  record(event: AuditEvent): void;
}

export class MemoryAuditSink implements AuditSink {
  readonly events: AuditEvent[] = [];
  record(event: AuditEvent): void {
    this.events.push(event);
  }
}

export const NULL_AUDIT: AuditSink = { record: () => undefined };
