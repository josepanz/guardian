// Métricas por hora de un sitio (emitidos, resueltos, fallidos, canjeados, escalados). Patrón:
// contador por bucket horario con `updateMany` + `increment` (atómico en la base) y alta en el
// primer evento. Cada fila lleva dimensiones de cardinalidad acotada: navegador y SO (buckets
// gruesos), acción (solo las conocidas del sitio; el resto cae en `other`) y el patrón de hostname
// permitido que coincidió (o `other`). Una métrica que falla NUNCA tumba la solicitud.
import { Injectable, Logger } from "@nestjs/common";
import type { CaptchaSite } from "@prisma/client";
import { ClockService } from "../../core/crypto/clock.service";
import { PrismaService } from "../../core/prisma/prisma.service";
import { DEFAULT_ACTION, type SiteConfig } from "./captcha.types";
import { hostMatches } from "./hosts";

export type MetricField = "issued" | "solved" | "failed" | "redeemed" | "escalated";

const HOUR_MS = 3_600_000;
export const OTHER = "other";

export interface MetricDims {
  readonly browser: string;
  readonly os: string;
  readonly action: string;
  readonly hostname: string;
}

export const DEFAULT_DIMS: MetricDims = {
  browser: OTHER,
  os: OTHER,
  action: DEFAULT_ACTION,
  hostname: OTHER,
};

/** Acota la cardinalidad: acción conocida del sitio o `other`; hostname = patrón permitido o `other`. */
export function boundedDims(
  site: Pick<CaptchaSite, "allowedHosts">,
  config: Pick<SiteConfig, "enforcedActions">,
  raw: { browser: string; os: string; action: string; host: string },
): MetricDims {
  const known = new Set([DEFAULT_ACTION, ...config.enforcedActions]);
  const pattern = site.allowedHosts.find((p) => hostMatches(raw.host, p));
  return {
    browser: raw.browser,
    os: raw.os,
    action: known.has(raw.action) ? raw.action : OTHER,
    hostname: pattern ?? OTHER,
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
