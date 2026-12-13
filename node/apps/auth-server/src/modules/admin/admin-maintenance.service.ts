// Purga bajo demanda de filas vencidas (recurso de PLATAFORMA). Patrón: fachada que dispara la MISMA
// tarea que el job periódico y el CronJob (`PurgeService.run`, idempotente y bajo advisory lock: si
// otro pod ya purga, devuelve `purged: false`). Solo responde y audita conteos: ninguna fila ni dato.
import { Injectable } from "@nestjs/common";
import type { AdminPrincipal } from "../../common/auth/principal";
import { AuditService } from "../audit/audit.service";
import { PurgeService, type PurgeResult } from "../maintenance/purge.service";

@Injectable()
export class AdminMaintenanceService {
  constructor(
    private readonly purge: PurgeService,
    private readonly audit: AuditService,
  ) {}

  async runPurge(admin: AdminPrincipal): Promise<PurgeResult> {
    const result = await this.purge.run();
    const total = result.purged ? Object.values(result.counts).reduce((a, b) => a + b, 0) : 0;
    await this.audit.recordSafe({
      scope: `tenant:${admin.tenantPublicId}`,
      tenantId: admin.tenantId,
      actor: `user:${admin.userPublicId}`,
      action: "admin.maintenance.purge",
      resource: "maintenance:purge",
      outcome: "success",
      code: "PURGE_REQUESTED",
      detail: { purged: result.purged, total },
    });
    return result;
  }
}
