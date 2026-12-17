// Métricas por hora de un sitio (emitidos, resueltos, fallidos, canjeados, escalados). Patrón:
// contador por bucket horario con `updateMany` + `increment` (atómico en la base) y alta en el
// primer evento. Cada fila lleva dimensiones de cardinalidad acotada: navegador y SO (buckets
// gruesos), acción (solo las conocidas del sitio; el resto cae en `other`), el patrón de hostname
// permitido que coincidió (o `other`), el proveedor que actuó (`local|turnstile|hcaptcha|recaptcha`)
// y el nivel (`pow|arithmetic|riddle|slider|gateway|bypass|failover`; lo desconocido, `other`).
// Una métrica que falla NUNCA tumba la solicitud.
import { Injectable, Logger } from "@nestjs/common";
import type { CaptchaSite } from "@prisma/client";
import { ClockService } from "../../core/crypto/clock.service";
import { PrismaService } from "../../core/prisma/prisma.service";
import { DEFAULT_ACTION, isGatewayProvider, type SiteConfig } from "./captcha.types";
import { hostMatches } from "./hosts";

export type MetricField = "issued" | "solved" | "failed" | "redeemed" | "escalated";

const HOUR_MS = 3_600_000;
export const OTHER = "other";

/** Proveedor que actuó: el motor local o uno de los externos. */
export const METRIC_PROVIDERS = ["local", "turnstile", "hcaptcha", "recaptcha"] as const;
/** Nivel: tipo de desafío servido, el bypass del sitio suspendido o el failover endurecido. */
export const METRIC_LEVELS = [
  "pow",
  "arithmetic",
  "riddle",
  "slider",
  "gateway",
  "bypass",
  "failover",
] as const;

export interface MetricDims {
  readonly browser: string;
  readonly os: string;
  readonly action: string;
  readonly hostname: string;
  readonly provider: string;
  readonly level: string;
}

export const DEFAULT_DIMS: MetricDims = {
  browser: OTHER,
  os: OTHER,
  action: DEFAULT_ACTION,
  hostname: OTHER,
  provider: OTHER,
  level: OTHER,
};

const isLevel = (v: string): boolean => (METRIC_LEVELS as readonly string[]).includes(v);

/**
 * Acota la cardinalidad: acción conocida del sitio o `other`; hostname = patrón permitido o `other`;
 * proveedor y nivel salen de conjuntos cerrados (sin dato, `other`).
 */
export function boundedDims(
  site: Pick<CaptchaSite, "allowedHosts">,
  config: Pick<SiteConfig, "enforcedActions" | "gateway">,
  raw: {
    browser: string;
    os: string;
    action: string;
    host: string;
    kind?: string | undefined;
    failover?: boolean | undefined;
  },
): MetricDims {
  const known = new Set([DEFAULT_ACTION, ...config.enforcedActions]);
  const pattern = site.allowedHosts.find((p) => hostMatches(raw.host, p));
  const gateway = raw.kind === "gateway";
  const provider =
    raw.kind === undefined
      ? OTHER
      : gateway
        ? config.gateway !== undefined && isGatewayProvider(config.gateway.provider)
          ? config.gateway.provider
          : OTHER
        : "local";
  return {
    browser: raw.browser,
    os: raw.os,
    action: known.has(raw.action) ? raw.action : OTHER,
    hostname: pattern ?? OTHER,
    provider,
    level:
      raw.failover === true
        ? "failover"
        : raw.kind !== undefined && isLevel(raw.kind)
          ? raw.kind
          : OTHER,
  };
}

export interface MetricBucketView {
  readonly bucket: string;
  readonly issued: number;
  readonly solved: number;
  readonly failed: number;
  readonly redeemed: number;
  readonly escalated: number;
}

export interface MetricFilters {
  readonly action?: string | undefined;
  readonly hostname?: string | undefined;
  readonly browser?: string | undefined;
  readonly os?: string | undefined;
  /** `local|turnstile|hcaptcha|recaptcha|other`. */
  readonly provider?: string | undefined;
  /** `pow|arithmetic|riddle|slider|gateway|bypass|failover|other`. */
  readonly level?: string | undefined;
}

@Injectable()
export class CaptchaMetricsService {
  private readonly logger = new Logger(CaptchaMetricsService.name);

  constructor(
    private readonly prisma: PrismaService,
    private readonly clock: ClockService,
  ) {}

  private bucketNow(): Date {
    return new Date(Math.floor(this.clock.nowDate().getTime() / HOUR_MS) * HOUR_MS);
  }

  async bump(
    siteId: string,
    fields: MetricField | readonly MetricField[],
    dims: MetricDims = DEFAULT_DIMS,
  ): Promise<void> {
    const bucket = this.bucketNow();
    const list = typeof fields === "string" ? [fields] : fields;
    const data = Object.fromEntries(list.map((f) => [f, { increment: 1 }]));
    const create = Object.fromEntries(list.map((f) => [f, 1]));
    const where = { siteId, bucket, ...dims };
    try {
      const { count } = await this.prisma.captchaMetricHourly.updateMany({ where, data });
      if (count > 0) return;
      try {
        await this.prisma.captchaMetricHourly.create({ data: { ...where, ...create } });
      } catch {
        // Otro pod creó el bucket entre medio: se reintenta el incremento una vez.
        await this.prisma.captchaMetricHourly.updateMany({ where, data });
      }
    } catch (e) {
      this.logger.warn(
        `No se pudo registrar la métrica ${list.join("+")}: ${e instanceof Error ? e.name : "error"}`,
      );
    }
  }

  /**
   * Tasa de verificación (verificados / emitidos) de las últimas 24 h, por sitio. `null` si no
   * hubo emisiones. "Verificado" = token canjeado en `siteverify` (`redeemed`).
   */
  async verifiedRates(siteIds: readonly string[]): Promise<ReadonlyMap<string, number | null>> {
    const out = new Map<string, number | null>(siteIds.map((id) => [id, null]));
    if (siteIds.length === 0) return out;
    const since = new Date(this.bucketNow().getTime() - 23 * HOUR_MS);
    const rows = await this.prisma.captchaMetricHourly.findMany({
      where: { siteId: { in: [...siteIds] }, bucket: { gte: since } },
    });
    const sums = new Map<string, { issued: number; redeemed: number }>();
    for (const r of rows) {
      const acc = sums.get(r.siteId) ?? { issued: 0, redeemed: 0 };
      acc.issued += r.issued;
      acc.redeemed += r.redeemed;
      sums.set(r.siteId, acc);
    }
    for (const [id, v] of sums) {
      out.set(id, v.issued === 0 ? null : Math.round((v.redeemed / v.issued) * 10_000) / 10_000);
    }
    return out;
  }

  /** Serie horaria (suma de todas las dimensiones que cumplen los filtros). */
  async recent(
    siteId: string,
    hours: number,
    filters: MetricFilters = {},
  ): Promise<readonly MetricBucketView[]> {
    const since = new Date(this.bucketNow().getTime() - (hours - 1) * HOUR_MS);
    const rows = await this.prisma.captchaMetricHourly.findMany({
      where: {
        siteId,
        bucket: { gte: since },
        ...(filters.action === undefined ? {} : { action: filters.action }),
        ...(filters.hostname === undefined ? {} : { hostname: filters.hostname }),
        ...(filters.browser === undefined ? {} : { browser: filters.browser }),
        ...(filters.os === undefined ? {} : { os: filters.os }),
        ...(filters.provider === undefined ? {} : { provider: filters.provider }),
        ...(filters.level === undefined ? {} : { level: filters.level }),
      },
      orderBy: { bucket: "asc" },
    });
    const byBucket = new Map<
      string,
      { -readonly [K in keyof MetricBucketView]: MetricBucketView[K] }
    >();
    for (const r of rows) {
      const key = r.bucket.toISOString();
      const acc = byBucket.get(key) ?? {
        bucket: key,
        issued: 0,
        solved: 0,
        failed: 0,
        redeemed: 0,
        escalated: 0,
      };
      acc.issued += r.issued;
      acc.solved += r.solved;
      acc.failed += r.failed;
      acc.redeemed += r.redeemed;
      acc.escalated += r.escalated;
      byBucket.set(key, acc);
    }
    return [...byBucket.values()].sort((a, b) => a.bucket.localeCompare(b.bucket));
  }
}
