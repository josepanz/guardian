// Tareas de mantenimiento de una sola pasada para CronJobs de Kubernetes. Patrón: command — un
// contexto de aplicación Nest sin HTTP ejecuta UNA tarea idempotente y termina con código de salida.
//   node dist/cli/maintenance.js purge             purga de filas vencidas (advisory lock: un solo pod purga)
//   node dist/cli/maintenance.js data-audit-anchor  ancla la cabeza de data_audit_log en audit_event
//   node dist/cli/maintenance.js master-keys-sync  refleja en DB los estados de master key (retiros)
//   node dist/cli/maintenance.js master-keys-reencrypt  lleva lo cifrado a la versión activa (conteos)
// Solo escribe conteos y estados en el log: nunca material de clave ni datos de usuario.
import "reflect-metadata";
import { NestFactory } from "@nestjs/core";
import { AppModule } from "../app.module";
import { JsonLogger } from "../common/logging/json-logger";
import { loadAppConfig } from "../core/config";
import { DataAuditService } from "../modules/data-audit/data-audit.service";
import { MasterKeySyncService } from "../modules/master-keys/master-key-sync.service";
import { MasterKeyReencryptService } from "../modules/master-keys/reencrypt.service";
import { PurgeService } from "../modules/maintenance/purge.service";

type Task = "purge" | "master-keys-sync" | "master-keys-reencrypt" | "data-audit-anchor";

function parseTask(arg: string | undefined): Task | undefined {
  return arg === "purge" ||
    arg === "master-keys-sync" ||
    arg === "master-keys-reencrypt" ||
    arg === "data-audit-anchor"
    ? arg
    : undefined;
}

async function main(): Promise<number> {
  const task = parseTask(process.argv[2]);
  if (task === undefined) {
    process.stderr.write(
      "Uso: maintenance.js <purge|master-keys-sync|master-keys-reencrypt|data-audit-anchor>\n",
    );
    return 2;
  }
  const config = loadAppConfig();
  const logger = new JsonLogger(config.logLevel);
  // eslint-disable-next-line @typescript-eslint/no-unsafe-class-instance-assignment -- opciones de Nest: clase de datos sin métodos, no exportada
  const app = await NestFactory.createApplicationContext(AppModule, { logger });
  try {
    if (task === "purge") {
      const result = await app.get(PurgeService).run();
      logger.log(JSON.stringify({ task, ...result }), "Maintenance");
    } else if (task === "data-audit-anchor") {
      const anchored = await app.get(DataAuditService).anchor();
      logger.log(JSON.stringify({ task, anchored }), "Maintenance");
    } else if (task === "master-keys-reencrypt") {
      const report = await app.get(MasterKeyReencryptService).run();
      logger.log(JSON.stringify({ task, ...report }), "Maintenance");
    } else {
      await app.get(MasterKeySyncService).sync();
      logger.log(JSON.stringify({ task, synced: true }), "Maintenance");
    }
    return 0;
  } finally {
    await app.close();
  }
}

main().then(
  (code) => process.exit(code),
  (error: unknown) => {
    const name = error instanceof Error ? error.name : "Error";
    process.stderr.write(
      `${JSON.stringify({ level: "error", msg: "Fallo de mantenimiento", error: name })}\n`,
    );
    process.exit(1);
  },
);
