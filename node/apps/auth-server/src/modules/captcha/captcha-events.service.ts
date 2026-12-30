// Log de eventos por sitio (`captcha_event`). Patrón: buffer en memoria + escritura por lotes, para
// no tocar la base en el camino caliente de issue/solve/redeem.
//  - `record` NUNCA bloquea ni falla: encola y vuelve. Un lote se escribe cada 2 s o al llegar a 200.
//  - El buffer tiene tope (`BUFFER_CAP`): superado, los eventos nuevos se descartan (y se cuentan).
//  - Si el pod cae (o la base no responde al volcar), se PIERDE a lo sumo el buffer pendiente (~2 s
//    de eventos): es telemetría, no auditoría. La auditoría de verdad es `audit_event`.
//  - Siempre guarda `ipH` (HMAC con fecha, mismo esquema de GCT-1) y buckets de navegador/SO. La IP y el
//    User-Agent en claro se guardan salvo que el sitio los apague (`config.events`): el llamador
//    decide si los pasa; este servicio solo los trunca (IP 45, UA 512).
import { Injectable, Logger, type OnModuleDestroy } from "@nestjs/common";
import type { Prisma } from "@prisma/client";
import { PrismaService } from "../../core/prisma/prisma.service";
import { normalizeIp, normalizeIpPrefix, userAgentNeedle } from "./client-ip";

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
/** Tope del conteo de `withTotal`. */
export const EVENTS_TOTAL_CAP = 10_000;
/** Filas por consulta y tope total de la exportación. */
export const EXPORT_BATCH = 500;
export const EXPORT_MAX_ROWS = 100_000;
export const EVENT_PROVIDERS = ["local", "turnstile", "hcaptcha", "recaptcha", "other"] as const;
export const TOP_FIELDS = ["ipH", "ip", "userAgent"] as const;
export type TopField = (typeof TOP_FIELDS)[number];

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
  /** Id del desafío. */
  readonly cid?: string | undefined;
  /** Proveedor que actuó (`local` o el externo). */
  readonly provider?: string | undefined;
  /** IP en claro, ya canónica; solo si el sitio no apagó `events.storeClientIp`. */
  readonly ip?: string | undefined;
  /** User-Agent en claro; solo si el sitio no apagó `events.storeUserAgent`. */
  readonly userAgent?: string | undefined;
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
  /** `null` si el sitio no guardó la IP en claro. */
  readonly ip: string | null;
  readonly userAgent: string | null;
  readonly cid: string | null;
  readonly provider: string | null;
}

export class InvalidEventFilterError extends Error {
  constructor(readonly filter: "ip" | "ipPrefix" | "userAgent") {
    super(`INVALID_EVENT_FILTER:${filter}`);
    this.name = "InvalidEventFilterError";
  }
}

export interface EventFilters {
  readonly outcomes?: readonly EventOutcome[] | undefined;
  readonly hostname?: string | undefined;
  readonly action?: string | undefined;
  readonly from?: Date | undefined;
  readonly to?: Date | undefined;
  /** Id de un evento: solo los de la misma IP (mismo `ipH`, es decir, el mismo día UTC). */
  readonly sameIpAs?: string | undefined;
  /** IP exacta en claro (v4 o v6); solo coincide con eventos que la guardaron. */
  readonly ip?: string | undefined;
  /** Prefijo de IP (`10.1.` o `2001:db8:`) sobre las guardadas en claro. */
  readonly ipPrefix?: string | undefined;
  /** Texto contenido en el User-Agent guardado (sin distinguir mayúsculas; sin regex). */
  readonly userAgent?: string | undefined;
  readonly cid?: string | undefined;
  /** `other` incluye los eventos sin dato. */
  readonly provider?: string | undefined;
  readonly kind?: string | undefined;
  readonly level?: number | undefined;
  readonly errorCode?: string | undefined;
  readonly browser?: string | undefined;
  readonly os?: string | undefined;
  readonly cursor?: string | undefined;
  readonly limit?: number | undefined;
  /** Agrega `total` (contado hasta `EVENTS_TOTAL_CAP`) y `totalCapped`. */
  readonly withTotal?: boolean | undefined;
}

export interface EventsPage {
  readonly items: readonly EventView[];
  readonly nextCursor: string | null;
  readonly total?: number;
  readonly totalCapped?: boolean;
}

export interface EventsTop {
  readonly by: TopField;
  readonly items: readonly { readonly value: string; readonly count: number }[];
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
      ip: ev.ip?.slice(0, 45) ?? null,
      userAgent: ev.userAgent?.slice(0, 512) ?? null,
      cid: ev.cid?.slice(0, 64) ?? null,
      provider: ev.provider?.slice(0, 16) ?? null,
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

  /**
   * Borra la IP y el User-Agent en claro ya guardados de un sitio (el `ipH` y el resto del evento
   * se conservan). Devuelve cuántos eventos tenían alguno de los dos.
   */
  async clearClientData(siteId: string): Promise<number> {
    await this.flush(); // lo pendiente en el buffer también cuenta
    const { count } = await this.prisma.captchaEvent.updateMany({
      where: { siteId, OR: [{ ip: { not: null } }, { userAgent: { not: null } }] },
      data: { ip: null, userAgent: null },
    });
    return count;
  }

  /**
   * Condición de consulta de los filtros (sin cursor). `null`: el filtro `sameIpAs` no tiene
   * referencia, así que no hay resultados (nunca "todo").
   */
  private async whereOf(
    siteId: string,
    f: EventFilters,
  ): Promise<Prisma.CaptchaEventWhereInput | null> {
    const and: Prisma.CaptchaEventWhereInput[] = [];
    if (f.sameIpAs !== undefined) {
      const ref = await this.prisma.captchaEvent.findFirst({
        where: { id: f.sameIpAs, siteId },
      });
      if (ref === null || ref.ipH === "") return null;
      and.push({ ipH: ref.ipH });
    }
    // Filtros por IP/UA en claro: valores validados (un valor inválido es un error, nunca "todo").
    if (f.ip !== undefined) {
      const ip = normalizeIp(f.ip);
      if (ip === undefined) throw new InvalidEventFilterError("ip");
      and.push({ ip });
    }
    if (f.ipPrefix !== undefined) {
      const prefix = normalizeIpPrefix(f.ipPrefix);
      if (prefix === undefined) throw new InvalidEventFilterError("ipPrefix");
      and.push({ ip: { startsWith: prefix } });
    }
    if (f.userAgent !== undefined) {
      const needle = userAgentNeedle(f.userAgent);
      if (needle === undefined) throw new InvalidEventFilterError("userAgent");
      and.push({ userAgent: { contains: needle, mode: "insensitive" } });
    }
    if (f.provider === "other") and.push({ OR: [{ provider: "other" }, { provider: null }] });
    else if (f.provider !== undefined) and.push({ provider: f.provider });
    const exact = {
      hostname: f.hostname,
      action: f.action,
      cid: f.cid,
      kind: f.kind,
      level: f.level,
      errorCode: f.errorCode,
      browser: f.browser,
      os: f.os,
    };
    return {
      siteId,
      ...(Object.fromEntries(
        Object.entries(exact).filter(([, v]) => v !== undefined),
      ) as Prisma.CaptchaEventWhereInput),
      ...(f.outcomes === undefined || f.outcomes.length === 0
        ? {}
        : { outcome: { in: [...f.outcomes] } }),
      ...(f.from === undefined && f.to === undefined
        ? {}
        : {
            ts: {
              ...(f.from === undefined ? {} : { gte: f.from }),
              ...(f.to === undefined ? {} : { lte: f.to }),
            },
          }),
      ...(and.length === 0 ? {} : { AND: and }),
    };
  }

  async list(siteId: string, f: EventFilters): Promise<EventsPage> {
    const limit = Math.min(Math.max(f.limit ?? 50, 1), EVENTS_PAGE_MAX);
    const where = await this.whereOf(siteId, f);
    if (where === null) {
      return {
        items: [],
        nextCursor: null,
        ...(f.withTotal === true ? { total: 0, totalCapped: false } : {}),
      };
    }
    const page = await this.page(where, f.cursor, limit);
    if (f.withTotal !== true) return page;
    const found = await this.prisma.captchaEvent.count({ where, take: EVENTS_TOTAL_CAP + 1 });
    return {
      ...page,
      total: Math.min(found, EVENTS_TOTAL_CAP),
      totalCapped: found > EVENTS_TOTAL_CAP,
    };
  }

  private async page(
    where: Prisma.CaptchaEventWhereInput,
    rawCursor: string | undefined,
    limit: number,
  ): Promise<EventsPage> {
    const cursor = decodeEventCursor(rawCursor);
    const after: Prisma.CaptchaEventWhereInput | undefined =
      cursor === undefined
        ? undefined
        : { OR: [{ ts: { lt: cursor.ts } }, { ts: cursor.ts, id: { lt: cursor.id } }] };
    const rows = await this.prisma.captchaEvent.findMany({
      where: after === undefined ? where : { AND: [where, after] },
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
        ip: r.ip,
        userAgent: r.userAgent,
        cid: r.cid,
        provider: r.provider,
      })),
      nextCursor: last === undefined ? null : encodeCursor(last.ts, last.id),
    };
  }

  /**
   * Recorre los eventos filtrados por lotes (para exportar sin cargar todo en memoria), más nuevos
   * primero, hasta `EXPORT_MAX_ROWS`. El primer `next()` valida los filtros.
   */
  async *each(siteId: string, f: EventFilters): AsyncGenerator<readonly EventView[]> {
    const where = await this.whereOf(siteId, f);
    if (where === null) return;
    let cursor = f.cursor;
    let sent = 0;
    do {
      const page = await this.page(where, cursor, Math.min(EXPORT_BATCH, EXPORT_MAX_ROWS - sent));
      sent += page.items.length;
      if (page.items.length > 0) yield page.items;
      cursor = page.nextCursor ?? undefined;
    } while (cursor !== undefined && sent < EXPORT_MAX_ROWS);
  }

  /** Los valores con más eventos. Los nulos (dato no guardado) y vacíos no cuentan. */
  async top(siteId: string, by: TopField, f: EventFilters, limit: number): Promise<EventsTop> {
    const where = await this.whereOf(siteId, f);
    if (where === null) return { by, items: [] };
    const present: Prisma.CaptchaEventWhereInput =
      by === "ipH" ? { ipH: { not: "" } } : { [by]: { not: null } };
    const rows = await this.prisma.captchaEvent.groupBy({
      by: [by],
      where: { AND: [where, present] },
      _count: { _all: true },
      orderBy: { _count: { [by]: "desc" } },
      take: limit,
    });
    return {
      by,
      items: rows.map((r) => ({ value: String(r[by]), count: r._count._all })),
    };
  }
}
