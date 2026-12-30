// Purga programada de filas vencidas. Patrón: job idempotente bajo advisory lock — cada pod lo
// dispara, pero `pg_try_advisory_xact_lock` (id propio en core/prisma/advisory-locks.ts) deja que
// purgue uno solo; el resto sale sin hacer nada. Borra solo lo que ya no sirve para nada:
// `jti_record`, `par_request`, `oauth_interaction`, códigos de autorización, tokens de usuario
// (verificación y reset), transacciones de federación, sesiones de navegador vencidas, access
// tokens revocados ya vencidos, bloqueos por IP fuera de ventana y refresh tokens vencidos hace
// más de `PURGE_REFRESH_RETENTION_SECONDS` (se conservan un tiempo para detectar reuso tardío).
// Además los eventos del feed de revocaciones más viejos que `CREDENTIAL_EVENT_RETENTION_SECONDS`.
// Del captcha: canjes vencidos, fallos fuera de la ventana de riesgo, métricas horarias y eventos viejos
// (con la retención propia de cada sitio, `events.retentionDays`, si es menor que la global).
// Del outbox de webhooks: entregas y eventos más viejos que `WEBHOOKS_RETENTION_DAYS`.
// También marca como `expired` los pedidos maker-checker vencidos. Solo registra conteos.
import { Inject, Injectable, Logger } from "@nestjs/common";
import { Prisma } from "@prisma/client";
import { APP_CONFIG, type AppConfig } from "../../core/config";
import { ClockService } from "../../core/crypto/clock.service";
import { ADVISORY_LOCKS } from "../../core/prisma/advisory-locks";
import { PrismaService } from "../../core/prisma/prisma.service";
import { readSiteConfig } from "../captcha/site-config";
import { LoginPolicyService } from "../login-policy/login-policy.service";

export type PurgeResult =
  | { readonly purged: false }
  | { readonly purged: true; readonly counts: Readonly<Record<string, number>> };

const TX_TIMEOUT_MS = 60_000;
/** Un `device_code` vencido se conserva una hora para contestar `expired_token` y no `invalid_grant`. */
const DEVICE_RETENTION_MS = 3_600_000;
const WEBHOOK_EVENT_BATCH = 5000;

export const CAPTCHA_PURGE_BATCH = 5000;
export const CAPTCHA_PURGE_MAX_BATCHES = 100;

/** Repite un borrado acotado hasta que no queda nada o se alcanza el tope de lotes. */
async function inBatches(one: (take: number) => Promise<number>): Promise<number> {
  let total = 0;
  for (let i = 0; i < CAPTCHA_PURGE_MAX_BATCHES; i++) {
    const n = await one(CAPTCHA_PURGE_BATCH);
    total += n;
    if (n < CAPTCHA_PURGE_BATCH) break;
  }
  return total;
}

@Injectable()
export class PurgeService {
  private readonly logger = new Logger(PurgeService.name);

  constructor(
    @Inject(APP_CONFIG) private readonly config: AppConfig,
    private readonly prisma: PrismaService,
    private readonly clock: ClockService,
    private readonly loginPolicy: LoginPolicyService,
  ) {}

  /**
   * Retención de `data_audit_log`: borra el PREFIJO más viejo (hasta el último `seq` fuera de la
   * ventana) para que la cadena global conserve un tramo contiguo. Es la única escritura permitida
   * sobre el log y exige el rol de sesión `guardian.purge` dentro de esta transacción.
   */
  private async purgeDataAudit(tx: Prisma.TransactionClient, now: Date): Promise<number> {
    const cutoff = new Date(now.getTime() - this.config.dataAudit.retentionDays * 86_400_000);
    const boundary = await tx.dataAuditLog.findFirst({
      where: { occurredAt: { lt: cutoff } },
      orderBy: { seq: "desc" },
      select: { seq: true },
    });
    if (boundary === null) return 0;
    await tx.$queryRaw`SELECT set_config('guardian.purge', 'on', true)`;
    const { count } = await tx.dataAuditLog.deleteMany({ where: { seq: { lte: boundary.seq } } });
    await tx.$queryRaw`SELECT set_config('guardian.purge', 'off', true)`;
    return count;
  }

  /**
   * Tablas de captcha, por lotes (`CAPTCHA_PURGE_BATCH` filas, hasta `CAPTCHA_PURGE_MAX_BATCHES` lotes
   * por tabla y corrida). Cada lote es una sentencia corta; lo que sobre sale en la corrida siguiente.
   * Borrar es idempotente: no necesita el advisory lock.
   */
  private async purgeCaptcha(
    now: Date,
    cutoffs: { failureCutoff: Date; metricCutoff: Date; eventsCutoff: Date },
  ): Promise<Record<string, number>> {
    const db = this.prisma;
    const captchaRedemption = await inBatches(async (take) => {
      const rows = await db.captchaRedemption.findMany({
        where: { expiresAt: { lt: now } },
        select: { cid: true },
        take,
      });
      if (rows.length === 0) return 0;
      const where = { cid: { in: rows.map((r) => r.cid) } };
      return (await db.captchaRedemption.deleteMany({ where })).count;
    });
    const captchaFailure = await inBatches(async (take) => {
      const rows = await db.captchaFailure.findMany({
        where: { createdAt: { lt: cutoffs.failureCutoff } },
        select: { id: true },
        take,
      });
      if (rows.length === 0) return 0;
      const where = { id: { in: rows.map((r) => r.id) } };
      return (await db.captchaFailure.deleteMany({ where })).count;
    });
    // La métrica tiene clave compuesta: el lote es un tramo de buckets (del más viejo en adelante).
    const captchaMetric = await inBatches(async (take) => {
      const rows = await db.captchaMetricHourly.findMany({
        where: { bucket: { lt: cutoffs.metricCutoff } },
        select: { bucket: true },
        orderBy: { bucket: "asc" },
        take,
      });
      const last = rows.at(-1);
      if (last === undefined) return 0;
      const where = { bucket: { lte: last.bucket } };
      return (await db.captchaMetricHourly.deleteMany({ where })).count;
    });
    const captchaEvent = await this.purgeEvents({ ts: { lt: cutoffs.eventsCutoff } });
    return {
      captchaRedemption,
      captchaFailure,
      captchaMetric,
      captchaEvent,
      captchaEventSiteRetention: await this.purgeSiteEvents(now),
    };
  }

  private purgeEvents(where: Prisma.CaptchaEventWhereInput): Promise<number> {
    return inBatches(async (take) => {
      const rows = await this.prisma.captchaEvent.findMany({ where, select: { id: true }, take });
      if (rows.length === 0) return 0;
      const ids = { id: { in: rows.map((r) => r.id) } };
      return (await this.prisma.captchaEvent.deleteMany({ where: ids })).count;
    });
  }

  /**
   * Retención propia de cada sitio (`config.events.retentionDays`): sus eventos más viejos se van
   * antes que con el tope global. Nunca más tarde que el global (`CAPTCHA_EVENTS_RETENTION_DAYS`).
   */
  private async purgeSiteEvents(now: Date): Promise<number> {
    const globalDays = this.config.captcha.eventsRetentionDays;
    // Pocos sitios por instalación: se lee la config de todos y se decide en memoria (sin filtro JSON).
    const sites = await this.prisma.captchaSite.findMany({ select: { id: true, config: true } });
    let total = 0;
    for (const site of sites) {
      const days = readSiteConfig(site.config).events.retentionDays;
      if (days === undefined || days >= globalDays) continue;
      const cutoff = new Date(now.getTime() - days * 86_400_000);
      total += await this.purgeEvents({ siteId: site.id, ts: { lt: cutoff } });
    }
    return total;
  }

  /**
   * Outbox de webhooks (oleada 18c): las entregas con más de `WEBHOOKS_RETENTION_DAYS` se van (sea cual
   * sea su estado: una pendiente tan vieja es de un endpoint pausado y ya no sirve) y, después, los
   * eventos igual de viejos que se quedaron sin entregas. Por lotes: lo que sobre sale en la corrida
   * siguiente.
   */
  private async purgeWebhooks(
    tx: Prisma.TransactionClient,
    now: Date,
  ): Promise<Record<string, number>> {
    const cutoff = new Date(now.getTime() - this.config.webhooks.retentionDays * 86_400_000);
    const deliveries = (
      await tx.webhookDelivery.deleteMany({ where: { createdAt: { lt: cutoff } } })
    ).count;
    const old = await tx.webhookEvent.findMany({
      where: { createdAt: { lt: cutoff } },
      orderBy: { createdAt: "asc" },
      take: WEBHOOK_EVENT_BATCH,
    });
    const oldIds = old.map((e) => e.id);
    const held =
      oldIds.length === 0
        ? []
        : await tx.webhookDelivery.findMany({ where: { eventId: { in: oldIds } } });
    const heldIds = new Set(held.map((d) => d.eventId));
    const free = oldIds.filter((id) => !heldIds.has(id));
    const events =
      free.length === 0
        ? 0
        : (await tx.webhookEvent.deleteMany({ where: { id: { in: free } } })).count;
    return { webhookDelivery: deliveries, webhookEvent: events };
  }

  async run(): Promise<PurgeResult> {
    const now = this.clock.nowDate();
    const refreshCutoff = new Date(
      now.getTime() - this.config.purge.refreshRetentionSeconds * 1000,
    );
    const eventCutoff = new Date(
      now.getTime() - this.config.clientApi.eventRetentionSeconds * 1000,
    );
    // La política por IP vigente (base sobre entorno): un tope de bloqueo subido por la API no debe
    // dejar purgar bloqueos todavía activos.
    const ipPolicy = await this.loginPolicy.effectiveIp();
    const ipCutoff = new Date(
      now.getTime() - Math.max(ipPolicy.ipWindowSeconds, ipPolicy.ipLockoutMaxSeconds) * 1000,
    );
    const deviceCutoff = new Date(now.getTime() - DEVICE_RETENTION_MS);
    const failureCutoff = new Date(now.getTime() - this.config.captcha.failureWindowSeconds * 1000);
    const metricCutoff = new Date(
      now.getTime() - this.config.captcha.metricsRetentionDays * 86_400_000,
    );
    const eventsCutoff = new Date(
      now.getTime() - this.config.captcha.eventsRetentionDays * 86_400_000,
    );
    const result = await this.prisma.$transaction(
      async (tx): Promise<PurgeResult> => {
        const rows = await tx.$queryRaw<{ locked: boolean }[]>(
          Prisma.sql`SELECT pg_try_advisory_xact_lock(${ADVISORY_LOCKS.EXPIRED_ROWS_PURGE}::bigint) AS locked`,
        );
        if (rows[0]?.locked !== true) return { purged: false };
        const expired = { expiresAt: { lt: now } };
        const counts: Record<string, number> = {
          jtiRecord: (await tx.jtiRecord.deleteMany({ where: expired })).count,
          parRequest: (await tx.parRequest.deleteMany({ where: expired })).count,
          oauthInteraction: (await tx.oAuthInteraction.deleteMany({ where: expired })).count,
          authorizationCode: (await tx.authorizationCode.deleteMany({ where: expired })).count,
          // el `expired_token` se sigue contestando un rato después de vencer; luego la fila se va
          deviceAuthorization: (
            await tx.deviceAuthorization.deleteMany({ where: { expiresAt: { lt: deviceCutoff } } })
          ).count,
          userToken: (await tx.userToken.deleteMany({ where: expired })).count,
          federationTransaction: (await tx.federationTransaction.deleteMany({ where: expired }))
            .count,
          ssoSession: (await tx.ssoSession.deleteMany({ where: expired })).count,
          revokedToken: (await tx.revokedToken.deleteMany({ where: expired })).count,
          refreshToken: (
            await tx.refreshToken.deleteMany({ where: { expiresAt: { lt: refreshCutoff } } })
          ).count,
          credentialEvent: (
            await tx.credentialEvent.deleteMany({ where: { createdAt: { lt: eventCutoff } } })
          ).count,
          loginIpLock: (await tx.loginIpLock.deleteMany({ where: { updatedAt: { lt: ipCutoff } } }))
            .count,
        };
        Object.assign(counts, await this.purgeWebhooks(tx, now));
        counts.dataAuditLog = await this.purgeDataAudit(tx, now);
        counts.makerCheckerExpired = (
          await tx.makerCheckerRequest.updateMany({
            where: { status: "pending", expiresAt: { lt: now } },
            data: { status: "expired" },
          })
        ).count;
        return { purged: true, counts };
      },
      { timeout: TX_TIMEOUT_MS },
    );
    if (result.purged) {
      // Las tablas de captcha crecen mucho: fuera de la transacción, por lotes cortos.
      Object.assign(
        result.counts,
        await this.purgeCaptcha(now, { failureCutoff, metricCutoff, eventsCutoff }),
      );
      const total = Object.values(result.counts).reduce((a, b) => a + b, 0);
      if (total > 0) this.logger.log(`Purga de filas vencidas: ${JSON.stringify(result.counts)}`);
    }
    return result;
  }
}
