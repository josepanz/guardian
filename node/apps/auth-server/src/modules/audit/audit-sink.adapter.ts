// Adapter del `AuditSink` (síncrono) del core hacia la cadena de auditoría (asíncrona). Patrón:
// adapter + cola serial — los eventos se escriben en orden, sin bloquear la operación de claves.
// Solo se reenvían los eventos de seguridad (rechazos y exportaciones): `use`/`wrap`/`unwrap`/`destroy`
// ocurren en cada firma y saturarían la cadena; generate/rotate los registra el servicio.
import type { AuditEvent, AuditSink } from "@josepanz/guardian-core";
import { type AuditService, GLOBAL_AUDIT_SCOPE } from "./audit.service";

const FORWARDED: readonly AuditEvent["action"][] = ["reject", "export", "import"];

export class AuditSinkAdapter implements AuditSink {
  private queue: Promise<void> = Promise.resolve();

  constructor(
    private readonly audit: AuditService,
    private readonly scope: string = GLOBAL_AUDIT_SCOPE,
  ) {}

  record(event: AuditEvent): void {
    if (!FORWARDED.includes(event.action)) return;
    const reasonParts = [event.kcv === undefined ? "" : `kcv=${event.kcv}`, event.reason ?? ""];
    const input = {
      scope: this.scope,
      actor: event.actor,
      action: `key.${event.action}`,
      resource: event.kid === undefined ? "" : `signing_key:${event.kid}`,
      outcome: event.action === "reject" ? ("denied" as const) : ("success" as const),
      reason: reasonParts.filter((p) => p !== "").join(" "),
    };
    this.queue = this.queue.then(() => this.audit.recordSafe(input));
  }

  /** Espera a que se vacíe la cola (apagado ordenado y tests). */
  flush(): Promise<void> {
    return this.queue;
  }
}
