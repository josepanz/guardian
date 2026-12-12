// Métricas por hora de un sitio (emitidos, resueltos, fallidos, canjeados). Patrón: contador por
// bucket horario con `updateMany` + `increment` (atómico en la base) y alta en el primer evento.
// Una métrica que falla NUNCA tumba la solicitud: se registra el nombre del error y se sigue.
import { Injectable, Logger } from "@nestjs/common";
import { ClockService } from "../../core/crypto/clock.service";
import { PrismaService } from "../../core/prisma/prisma.service";

export type MetricField = "issued" | "solved" | "failed" | "redeemed";

const HOUR_MS = 3_600_000;

export interface MetricBucketView {
  readonly bucket: string;
  readonly issued: number;
  readonly solved: number;
  readonly failed: number;
  readonly redeemed: number;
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

  async bump(siteId: string, field: MetricField): Promise<void> {
    const bucket = this.bucketNow();
    const data = { [field]: { increment: 1 } };
    try {
      const { count } = await this.prisma.captchaMetricHourly.updateMany({
        where: { siteId, bucket },
        data,
      });
      if (count > 0) return;
      try {
        await this.prisma.captchaMetricHourly.create({ data: { siteId, bucket, [field]: 1 } });
      } catch {
        // Otro pod creó el bucket entre medio: se reintenta el incremento una vez.
        await this.prisma.captchaMetricHourly.updateMany({ where: { siteId, bucket }, data });
      }
    } catch (e) {
      this.logger.warn(
        `No se pudo registrar la métrica ${field}: ${e instanceof Error ? e.name : "error"}`,
      );
    }
  }

  async recent(siteId: string, hours: number): Promise<readonly MetricBucketView[]> {
    const since = new Date(this.bucketNow().getTime() - (hours - 1) * HOUR_MS);
    const rows = await this.prisma.captchaMetricHourly.findMany({
      where: { siteId, bucket: { gte: since } },
      orderBy: { bucket: "asc" },
    });
    return rows.map((r) => ({
      bucket: r.bucket.toISOString(),
      issued: r.issued,
      solved: r.solved,
      failed: r.failed,
      redeemed: r.redeemed,
    }));
  }
}
