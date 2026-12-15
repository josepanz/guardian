// Log de eventos por sitio (`captcha_event`). Patrón: buffer en memoria + escritura por lotes, para
// no tocar la base en el camino caliente de issue/solve/redeem.
//  - `record` NUNCA bloquea ni falla: encola y vuelve. Un lote se escribe cada 2 s o al llegar a 200.
//  - El buffer tiene tope (`BUFFER_CAP`): superado, los eventos nuevos se descartan (y se cuentan).
//  - Si el pod cae (o la base no responde al volcar), se PIERDE a lo sumo el buffer pendiente (~2 s
//    de eventos): es telemetría, no auditoría. La auditoría de verdad es `audit_event`.
//  - Nunca guarda la IP: solo `ipH` (HMAC con fecha, mismo esquema de GCT-1) y buckets de navegador/SO.
import { Injectable, Logger, type OnModuleDestroy } from "@nestjs/common";
import type { Prisma } from "@prisma/client";
import { PrismaService } from "../../core/prisma/prisma.service";

export const EVENT_OUTCOMES = [
  "issued",
  "solved",
  "failed",
  "verified",
  "invalid",
  "duplicate",
  "expired",
  "rejected-suspended",
  "bypass",
] as const;
export type EventOutcome = (typeof EVENT_OUTCOMES)[number];

export const isEventOutcome = (v: unknown): v is EventOutcome =>
  (EVENT_OUTCOMES as readonly unknown[]).includes(v);

export const FLUSH_INTERVAL_MS = 2000;
export const FLUSH_BATCH = 200;
export const BUFFER_CAP = 5000;
export const EVENTS_PAGE_MAX = 100;

export interface CaptchaEventInput {
  readonly siteId: string;
  readonly outcome: EventOutcome;
  readonly kind?: string | undefined;
  readonly level?: number | undefined;
  readonly action: string;
  readonly hostname: string;
  /** HMAC de la IP con la fecha; cadena vacía si no hay IP. */
  readonly ipH: string;
  readonly browser: string;
  readonly os: string;
  readonly interaction?: "click" | "auto" | undefined;
  readonly interacted?: boolean | undefined;
  readonly solveMs?: number | undefined;
  readonly score?: number | undefined;
  readonly errorCode?: string | undefined;
}

export interface EventView {
  readonly id: string;
  readonly ts: string;
  readonly outcome: string;
  readonly kind: string | null;
  readonly level: number | null;
  readonly action: string;
  readonly hostname: string;
  readonly browser: string;
  readonly os: string;
  readonly interaction: string | null;
  readonly interacted: boolean | null;
  readonly solveMs: number | null;
  readonly score: number | null;
  readonly errorCode: string | null;
}

export interface EventFilters {
  readonly outcomes?: readonly EventOutcome[] | undefined;
  readonly hostname?: string | undefined;
  readonly action?: string | undefined;
  readonly from?: Date | undefined;
  readonly to?: Date | undefined;
  /** Id de un evento: solo los de la misma IP (mismo `ipH`, es decir, el mismo día UTC). */
  readonly sameIpAs?: string | undefined;
  readonly cursor?: string | undefined;
  readonly limit?: number | undefined;
}

export interface EventsPage {
  readonly items: readonly EventView[];
  readonly nextCursor: string | null;
}

function encodeCursor(ts: Date, id: string): string {
  return Buffer.from(`${ts.toISOString()}|${id}`, "utf8").toString("base64url");
}

function decodeEventCursor(raw: string | undefined): { ts: Date; id: string } | undefined {
  if (raw === undefined || raw === "") return undefined;
  const [iso, id, ...rest] = Buffer.from(raw.slice(0, 200), "base64url")
    .toString("utf8")
    .split("|");
  const ts = iso === undefined ? undefined : new Date(iso);
  if (ts === undefined || Number.isNaN(ts.getTime()) || id === undefined || rest.length > 0) {
    return undefined;
  }
  return /^[0-9a-f-]{36}$/.test(id) ? { ts, id } : undefined;
}

@Injectable()
export class CaptchaEventsService implements OnModuleDestroy {
  private readonly logger = new Logger(CaptchaEventsService.name);
  private buffer: Prisma.CaptchaEventCreateManyInput[] = [];
  private timer: NodeJS.Timeout | undefined;
  private flushing: Promise<void> = Promise.resolve();
  private dropped = 0;

  constructor(private readonly prisma: PrismaService) {}

  /** Encola un evento. No lanza, no espera a la base. */
  record(ev: CaptchaEventInput, at: Date = new Date()): void {
    if (this.buffer.length >= BUFFER_CAP) {
      this.dropped += 1;
      return;
    }
    this.buffer.push({
      siteId: ev.siteId,
      ts: at,
      outcome: ev.outcome,
      kind: ev.kind ?? null,
      level: ev.level ?? null,
      action: ev.action.slice(0, 32),
      hostname: ev.hostname.slice(0, 253),
      ipH: ev.ipH,
      browser: ev.browser,
      os: ev.os,
      interaction: ev.interaction ?? null,
      interacted: ev.interacted ?? null,
      solveMs: ev.solveMs ?? null,
      score: ev.score ?? null,
      errorCode: ev.errorCode?.slice(0, 64) ?? null,
    });
    this.ensureTimer();
    if (this.buffer.length >= FLUSH_BATCH) void this.flush();
  }

  /** Eventos pendientes de volcar (para tests y diagnóstico). */
  get pending(): number {
    return this.buffer.length;
  }

  private ensureTimer(): void {
    if (this.timer !== undefined) return;
    this.timer = setInterval(() => void this.flush(), FLUSH_INTERVAL_MS);
    this.timer.unref();
  }

  /** Vuelca el buffer. Los volcados se encadenan (uno a la vez). Un fallo descarta ese lote. */
  flush(): Promise<void> {
    const batch = this.buffer;
    if (batch.length === 0 && this.dropped === 0) return this.flushing;
    this.buffer = [];
    const dropped = this.dropped;
    this.dropped = 0;
    this.flushing = this.flushing.then(async () => {
      if (dropped > 0) {
        this.logger.warn(`Buffer de eventos de captcha lleno: ${String(dropped)} descartados`);
      }
      if (batch.length === 0) return;
      try {
        await this.prisma.captchaEvent.createMany({ data: batch });
      } catch (e) {
        this.logger.warn(
          `No se pudo volcar ${String(batch.length)} eventos de captcha (descartados): ${e instanceof Error ? e.name : "error"}`,
        );
      }
    });
    return this.flushing;
  }

  async onModuleDestroy(): Promise<void> {
    if (this.timer !== undefined) clearInterval(this.timer);
    this.timer = undefined;
    await this.flush();
  }

  async list(siteId: string, f: EventFilters): Promise<EventsPage> {
    const limit = Math.min(Math.max(f.limit ?? 50, 1), EVENTS_PAGE_MAX);
    const and: Prisma.CaptchaEventWhereInput[] = [];
    if (f.sameIpAs !== undefined) {
      const ref = await this.prisma.captchaEvent.findFirst({
        where: { id: f.sameIpAs, siteId },
      });
      // Sin referencia (o sin IP conocida) el filtro no devuelve nada: nunca "todo".
      if (ref === null || ref.ipH === "") return { items: [], nextCursor: null };
      and.push({ ipH: ref.ipH });
    }
    const cursor = decodeEventCursor(f.cursor);
    if (cursor !== undefined) {
      and.push({
        OR: [{ ts: { lt: cursor.ts } }, { ts: cursor.ts, id: { lt: cursor.id } }],
      });
    }
    const rows = await this.prisma.captchaEvent.findMany({
      where: {
        siteId,
        ...(f.outcomes === undefined || f.outcomes.length === 0
          ? {}
          : { outcome: { in: [...f.outcomes] } }),
        ...(f.hostname === undefined ? {} : { hostname: f.hostname }),
        ...(f.action === undefined ? {} : { action: f.action }),
        ...(f.from === undefined && f.to === undefined
          ? {}
          : {
              ts: {
                ...(f.from === undefined ? {} : { gte: f.from }),
                ...(f.to === undefined ? {} : { lte: f.to }),
              },
            }),
        ...(and.length === 0 ? {} : { AND: and }),
      },
      orderBy: [{ ts: "desc" }, { id: "desc" }],
      take: limit + 1,
    });
    const items = rows.slice(0, limit);
    const last = rows.length > limit ? items.at(-1) : undefined;
    return {
      items: items.map((r): EventView => ({
        id: r.id,
        ts: r.ts.toISOString(),
        outcome: r.outcome,
        kind: r.kind,
        level: r.level,
        action: r.action,
        hostname: r.hostname,
        browser: r.browser,
        os: r.os,
        interaction: r.interaction,
        interacted: r.interacted,
        solveMs: r.solveMs,
        score: r.score,
        errorCode: r.errorCode,
      })),
      nextCursor: last === undefined ? null : encodeCursor(last.ts, last.id),
    };
  }
}
