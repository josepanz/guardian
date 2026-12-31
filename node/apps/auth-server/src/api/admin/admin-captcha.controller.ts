// API de administración de sitios de captcha (`/v1/admin/tenants/:tenantId/captcha-sites`). Cada ruta
// declara `@RequirePermissions`. La secreta del sitio solo se devuelve al crear o al rotar, una vez.
import {
  BadRequestException,
  Body,
  Controller,
  Delete,
  Get,
  Headers,
  HttpCode,
  Param,
  Patch,
  Post,
  Put,
  Query,
  Res,
} from "@nestjs/common";
import { Transform, Type } from "class-transformer";
import {
  ArrayMaxSize,
  ArrayMinSize,
  IsArray,
  IsIn,
  IsInt,
  IsISO8601,
  IsObject,
  IsOptional,
  IsString,
  IsUUID,
  Length,
  Matches,
  Max,
  MaxLength,
  Min,
} from "class-validator";
import type { Response } from "express";
import { Readable } from "node:stream";
import { pipeline } from "node:stream/promises";
import { CurrentAdmin, type AdminPrincipal } from "../../common/auth/principal";
import { RequirePermissions } from "../../common/decorators/require-permissions.decorator";
import { StepUp } from "../../common/decorators/step-up.decorator";
import type { Page } from "../../modules/admin/admin-support";
import {
  EVENT_OUTCOMES,
  EVENT_PROVIDERS,
  InvalidEventFilterError,
  TOP_FIELDS,
  type EventFilters,
  type EventOutcome,
  type EventsPage,
  type EventsTop,
  type EventView,
  type TopField,
} from "../../modules/captcha/captcha-events.service";
import {
  MAX_METRIC_HOURS,
  METRIC_LEVELS,
  METRIC_PROVIDERS,
  totalsOf,
  type MetricBucketView,
  type MetricRange,
  type MetricTotals,
} from "../../modules/captcha/captcha-metrics.service";
import {
  ACTION_RE,
  GATEWAY_PROVIDERS,
  LOCAL_KINDS,
  WIDGET_MODES,
} from "../../modules/captcha/captcha.types";
import { ACR_MFA } from "../../modules/mfa/acr";
import { toCsv } from "../../modules/email-rules/email-rules-csv";
import { BROWSERS, OSES } from "../../modules/captcha/ua";
import {
  CaptchaSiteService,
  MAX_GRACE_HOURS,
  type SiteView,
} from "../../modules/captcha/captcha-site.service";
import { AdminVisibilityService } from "../../modules/admin/admin-visibility.service";
import { IncludeDeletedQuery } from "./admin-dto";

const ACTION = new RegExp(ACTION_RE);
const STEP_UP_MAX_AGE_SECONDS = 900;

export class SitesQuery extends IncludeDeletedQuery {
  /** Texto contenido en el nombre o en un hostname. */
  @IsOptional()
  @IsString()
  @MaxLength(253)
  search?: string;

  @IsOptional()
  @IsIn(["active", "suspended", "revoked"])
  status?: string;

  @IsOptional()
  @IsIn(["local", ...GATEWAY_PROVIDERS])
  provider?: string;

  @IsOptional()
  @IsIn(WIDGET_MODES)
  mode?: string;

  @IsOptional()
  @IsString()
  @MaxLength(253)
  hostname?: string;
}

export class CreateCaptchaSiteDto {
  @IsString()
  @Length(1, 100)
  name!: string;

  @IsArray()
  @ArrayMinSize(1)
  @ArrayMaxSize(50)
  @IsString({ each: true })
  @MaxLength(253, { each: true })
  allowedHosts!: string[];

  @IsOptional()
  @IsObject()
  config?: Record<string, unknown>;

  /** Secreta del proveedor del modo gateway; se guarda cifrada y no se devuelve nunca. */
  @IsOptional()
  @IsString()
  @Length(1, 512)
  gatewaySecret?: string;
}

export class UpdateCaptchaSiteDto {
  @IsOptional()
  @IsString()
  @Length(1, 100)
  name?: string;

  @IsOptional()
  @IsArray()
  @ArrayMinSize(1)
  @ArrayMaxSize(50)
  @IsString({ each: true })
  @MaxLength(253, { each: true })
  allowedHosts?: string[];

  @IsOptional()
  @IsObject()
  config?: Record<string, unknown>;

  @IsOptional()
  @IsIn(["active", "suspended"])
  status?: "active" | "suspended";

  /** Se mantiene por compatibilidad; lo recomendado es `PUT :siteId/gateway-secret` (con step-up). */
  @IsOptional()
  @IsString()
  @Length(1, 512)
  gatewaySecret?: string;

  /** Motivo del cambio: va a `changed_reason` de la auditoría de datos (el panel siempre lo manda). */
  @IsOptional()
  @IsString()
  @Length(1, 200)
  reason?: string;
}

export class GatewaySecretDto {
  /** Secreta del proveedor del modo gateway; solo escritura. */
  @IsString()
  @Length(1, 512)
  secret!: string;

  /** Motivo del cambio: va a `changed_reason` de la auditoría de datos (el panel siempre lo manda). */
  @IsOptional()
  @IsString()
  @Length(1, 200)
  reason?: string;
}

export class UpdateQuery {
  /** `true`: valida y devuelve el resultado sin escribir. */
  @IsOptional()
  @IsIn(["true", "false"])
  dryRun?: "true" | "false";
}

/** Cuerpo opcional de las rotaciones: gracia elegida en horas (sin valor, rige la global). */
export class RotateDto {
  @IsOptional()
  @Type(() => Number)
  @IsInt()
  @Min(0)
  @Max(MAX_GRACE_HOURS)
  graceHours?: number;
}

/** Versión de un `If-Match` (`"3"`, `W/"3"` o `3`); `undefined` si no vino o es `*` (sin condición). */
function parseIfMatch(raw: string | undefined): number | undefined {
  const v = raw?.trim();
  if (v === undefined || v === "" || v === "*") return undefined;
  const m = /^(?:W\/)?"?(\d{1,9})"?$/.exec(v);
  if (m?.[1] === undefined) throw new BadRequestException();
  return Number(m[1]);
}

export class MetricsQuery {
  @IsOptional()
  @Type(() => Number)
  @IsInt()
  @Min(1)
  @Max(720)
  hours?: number;

  /** Ventana explícita (máx. 720 h). Sin `from`, se cuentan `hours` (24) hacia atrás desde `to`. */
  @IsOptional()
  @IsISO8601()
  from?: string;

  @IsOptional()
  @IsISO8601()
  to?: string;

  /** `true`: responde `{ items, totals }` en lugar del arreglo. */
  @IsOptional()
  @IsIn(["true", "false"])
  totals?: "true" | "false";

  /** Filtros de dimensión (valores acotados: ver `captcha-metrics.service.ts`). */
  @IsOptional()
  @Matches(ACTION)
  action?: string;

  @IsOptional()
  @IsString()
  @MaxLength(253)
  hostname?: string;

  @IsOptional()
  @IsIn(BROWSERS)
  browser?: string;

  @IsOptional()
  @IsIn(OSES)
  os?: string;

  /** Proveedor que actuó (`other` = sin dato, p. ej. métricas anteriores a esta dimensión). */
  @IsOptional()
  @IsIn([...METRIC_PROVIDERS, "other"])
  provider?: string;

  /** Nivel servido (`failover` = desafío local endurecido tras un fallo del proveedor). */
  @IsOptional()
  @IsIn([...METRIC_LEVELS, "other"])
  level?: string;
}

const toList = ({ value }: { value: unknown }): unknown =>
  Array.isArray(value) ? value : typeof value === "string" ? value.split(",") : value;

export class EventsQuery {
  /** Uno o varios (`outcome=failed&outcome=invalid` o `outcome=failed,invalid`). */
  @IsOptional()
  @Transform(toList)
  @IsArray()
  @ArrayMaxSize(EVENT_OUTCOMES.length)
  @IsIn(EVENT_OUTCOMES, { each: true })
  outcome?: EventOutcome[];

  @IsOptional()
  @IsString()
  @MaxLength(253)
  hostname?: string;

  @IsOptional()
  @Matches(ACTION)
  action?: string;

  @IsOptional()
  @IsISO8601()
  from?: string;

  @IsOptional()
  @IsISO8601()
  to?: string;

  /** Id de un evento: devuelve solo los de la misma IP (mismo `ipH`, es decir, el mismo día UTC). */
  @IsOptional()
  @IsUUID()
  sameIpAs?: string;

  /** IP exacta en claro (v4 o v6); solo coincide con eventos de sitios que la guardan. */
  @IsOptional()
  @IsString()
  @MaxLength(64)
  ip?: string;

  /** Prefijo de IP con punto o dos puntos final (`10.1.`, `2001:db8:`). */
  @IsOptional()
  @IsString()
  @MaxLength(64)
  ipPrefix?: string;

  /** Texto contenido en el User-Agent guardado (sin regex; máx. 100). */
  @IsOptional()
  @IsString()
  @MaxLength(100)
  userAgent?: string;

  /** Id del desafío: la traza emitido -> resuelto -> verificado/duplicado. */
  @IsOptional()
  @IsString()
  @MaxLength(64)
  cid?: string;

  @IsOptional()
  @IsIn(EVENT_PROVIDERS)
  provider?: string;

  @IsOptional()
  @IsIn([...LOCAL_KINDS, "gateway", "bypass"])
  kind?: string;

  @IsOptional()
  @Type(() => Number)
  @IsInt()
  @Min(0)
  @Max(100)
  level?: number;

  @IsOptional()
  @IsString()
  @MaxLength(64)
  errorCode?: string;

  @IsOptional()
  @IsIn(BROWSERS)
  browser?: string;

  @IsOptional()
  @IsIn(OSES)
  os?: string;

  @IsOptional()
  @IsString()
  @MaxLength(200)
  cursor?: string;

  @IsOptional()
  @Type(() => Number)
  @IsInt()
  @Min(1)
  @Max(100)
  limit?: number;

  /** `true`: agrega `total` (hasta 10000) y `totalCapped`. */
  @IsOptional()
  @IsIn(["true", "false"])
  withTotal?: "true" | "false";
}

export class EventsTopQuery extends EventsQuery {
  @IsIn(TOP_FIELDS)
  by!: TopField;
}

export class EventsExportQuery extends EventsQuery {
  @IsOptional()
  @IsIn(["csv", "ndjson"])
  format?: "csv" | "ndjson";
}

const EXPORT_COLUMNS = [
  "id",
  "ts",
  "outcome",
  "kind",
  "level",
  "action",
  "hostname",
  "browser",
  "os",
  "interaction",
  "interacted",
  "solveMs",
  "score",
  "errorCode",
  "ip",
  "userAgent",
  "cid",
  "provider",
] as const satisfies readonly (keyof EventView)[];

async function* exportLines(
  format: "csv" | "ndjson",
  batches: AsyncGenerator<readonly EventView[]>,
  first: IteratorResult<readonly EventView[]>,
): AsyncGenerator<string> {
  if (format === "csv") yield toCsv([EXPORT_COLUMNS]);
  for (let next = first; next.done !== true; next = await batches.next()) {
    yield format === "csv"
      ? toCsv(next.value.map((e) => EXPORT_COLUMNS.map((c) => e[c])))
      : next.value.map((e) => `${JSON.stringify(e)}\n`).join("");
  }
}

function metricRange(q: MetricsQuery): number | MetricRange {
  const hours = q.hours ?? 24;
  if (q.from === undefined && q.to === undefined) return hours;
  const to = q.to === undefined ? new Date() : new Date(q.to);
  const from = q.from === undefined ? new Date(to.getTime() - hours * 3_600_000) : new Date(q.from);
  const span = to.getTime() - from.getTime();
  if (!(span >= 0 && span <= MAX_METRIC_HOURS * 3_600_000)) {
    throw new BadRequestException("from/to");
  }
  return { from, to };
}

/** Filtros de la consulta, ya tipados. */
function eventFilters(q: EventsQuery): EventFilters {
  return {
    outcomes: q.outcome,
    hostname: q.hostname,
    action: q.action,
    from: q.from === undefined ? undefined : new Date(q.from),
    to: q.to === undefined ? undefined : new Date(q.to),
    sameIpAs: q.sameIpAs,
    ip: q.ip,
    ipPrefix: q.ipPrefix,
    userAgent: q.userAgent,
    cid: q.cid,
    provider: q.provider,
    kind: q.kind,
    level: q.level,
    errorCode: q.errorCode,
    browser: q.browser,
    os: q.os,
    cursor: q.cursor,
    limit: q.limit,
    withTotal: q.withTotal === "true",
  };
}

/** Filtro de IP/UA inválido: 400 genérico (sin devolver el valor recibido). */
function badFilter(e: unknown): never {
  if (e instanceof InvalidEventFilterError) throw new BadRequestException(e.filter);
  throw e;
}

@Controller("v1/admin/tenants/:tenantId/captcha-sites")
export class AdminCaptchaController {
  constructor(
    private readonly sites: CaptchaSiteService,
    private readonly visibility: AdminVisibilityService,
  ) {}

  @Get()
  @RequirePermissions("captcha:read")
  async list(
    @CurrentAdmin() admin: AdminPrincipal,
    @Query() q: SitesQuery,
  ): Promise<Page<SiteView>> {
    return this.sites.list(admin.tenantId, await this.visibility.options(admin, q), {
      search: q.search,
      status: q.status,
      provider: q.provider,
      mode: q.mode,
      hostname: q.hostname,
    });
  }

  /** Restaura un sitio borrado (vuelve `suspended`). */
  @Post(":siteId/restore")
  @HttpCode(200)
  @RequirePermissions("captcha:update")
  restore(
    @CurrentAdmin() admin: AdminPrincipal,
    @Param("siteId") siteId: string,
  ): Promise<SiteView> {
    return this.sites.restore(admin, siteId);
  }

  @Post()
  @RequirePermissions("captcha:create")
  async create(
    @CurrentAdmin() admin: AdminPrincipal,
    @Body() dto: CreateCaptchaSiteDto,
    @Res({ passthrough: true }) res: Response,
  ): Promise<unknown> {
    res.status(201);
    const { site, secret } = await this.sites.create(admin, dto);
    return { ...site, secret };
  }

  @Get(":siteId")
  @RequirePermissions("captcha:read")
  async get(
    @CurrentAdmin() admin: AdminPrincipal,
    @Param("siteId") siteId: string,
    @Res({ passthrough: true }) res: Response,
  ): Promise<SiteView> {
    const site = await this.sites.get(admin.tenantId, siteId);
    res.setHeader("ETag", `"${String(site.version)}"`);
    return site;
  }

  @Patch(":siteId")
  @RequirePermissions("captcha:update")
  async update(
    @CurrentAdmin() admin: AdminPrincipal,
    @Param("siteId") siteId: string,
    @Body() dto: UpdateCaptchaSiteDto,
    @Query() q: UpdateQuery,
    @Headers("if-match") ifMatchHeader: string | undefined,
    @Res({ passthrough: true }) res: Response,
  ): Promise<SiteView> {
    const { reason, ...input } = dto;
    const ifMatch = parseIfMatch(ifMatchHeader);
    const dryRun = q.dryRun === "true";
    const view = await this.sites.update(admin, siteId, input, { ifMatch, reason, dryRun });
    res.setHeader("ETag", `"${String(view.version)}"`);
    if (dryRun) res.setHeader("X-Dry-Run", "true");
    return view;
  }

  /** Carga o reemplaza la secreta del proveedor gateway. Devuelve el sitio, nunca la secreta. */
  @Put(":siteId/gateway-secret")
  @RequirePermissions("captcha:update")
  @StepUp({ acr: ACR_MFA, maxAge: STEP_UP_MAX_AGE_SECONDS })
  async replaceGatewaySecret(
    @CurrentAdmin() admin: AdminPrincipal,
    @Param("siteId") siteId: string,
    @Body() dto: GatewaySecretDto,
    @Headers("if-match") ifMatchHeader: string | undefined,
    @Res({ passthrough: true }) res: Response,
  ): Promise<SiteView> {
    const view = await this.sites.replaceGatewaySecret(admin, siteId, dto.secret, {
      ifMatch: parseIfMatch(ifMatchHeader),
      reason: dto.reason,
    });
    res.setHeader("ETag", `"${String(view.version)}"`);
    return view;
  }

  @Post(":siteId/rotate-secret")
  @HttpCode(200)
  @RequirePermissions("captcha:update")
  async rotateSecret(
    @CurrentAdmin() admin: AdminPrincipal,
    @Param("siteId") siteId: string,
    @Body() dto: RotateDto,
  ): Promise<unknown> {
    const { site, secret } = await this.sites.rotateSecret(admin, siteId, dto.graceHours);
    return { ...site, secret };
  }

  @Post(":siteId/rotate-sitekey")
  @HttpCode(200)
  @RequirePermissions("captcha:update")
  rotateSiteKey(
    @CurrentAdmin() admin: AdminPrincipal,
    @Param("siteId") siteId: string,
    @Body() dto: RotateDto,
  ): Promise<SiteView> {
    return this.sites.rotateSiteKey(admin, siteId, dto.graceHours);
  }

  @Get(":siteId/metrics")
  @RequirePermissions("captcha:read")
  async metrics(
    @CurrentAdmin() admin: AdminPrincipal,
    @Param("siteId") siteId: string,
    @Query() q: MetricsQuery,
  ): Promise<
    readonly MetricBucketView[] | { items: readonly MetricBucketView[]; totals: MetricTotals }
  > {
    const items = await this.sites.metricsOf(admin.tenantId, siteId, metricRange(q), {
      action: q.action,
      hostname: q.hostname,
      browser: q.browser,
      os: q.os,
      provider: q.provider,
      level: q.level,
    });
    return q.totals === "true" ? { items, totals: totalsOf(items) } : items;
  }

  /** Log de eventos del sitio, más nuevos primero (paginado por cursor, máx. 100 por página). */
  @Get(":siteId/events")
  @RequirePermissions("captcha:read")
  events(
    @CurrentAdmin() admin: AdminPrincipal,
    @Param("siteId") siteId: string,
    @Query() q: EventsQuery,
  ): Promise<EventsPage> {
    return this.sites.eventsOf(admin.tenantId, siteId, eventFilters(q)).catch(badFilter);
  }

  /** Conteos agrupados: `by=ipH|ip|userAgent`, con los filtros del log (`limit` 10, máx. 100). */
  @Get(":siteId/events/top")
  @RequirePermissions("captcha:read")
  eventsTop(
    @CurrentAdmin() admin: AdminPrincipal,
    @Param("siteId") siteId: string,
    @Query() q: EventsTopQuery,
  ): Promise<EventsTop> {
    return this.sites
      .eventsTopOf(admin.tenantId, siteId, q.by, eventFilters(q), q.limit ?? 10)
      .catch(badFilter);
  }

  /**
   * Exportación del log (CSV o NDJSON) en streaming, con los mismos filtros; hasta 100000 filas.
   * Auditada. El CSV escapa los inicios de fórmula.
   */
  @Get(":siteId/events/export")
  @RequirePermissions("captcha:read")
  async eventsExport(
    @CurrentAdmin() admin: AdminPrincipal,
    @Param("siteId") siteId: string,
    @Query() q: EventsExportQuery,
    @Res() res: Response,
  ): Promise<void> {
    const format = q.format ?? "csv";
    const batches = await this.sites.exportEvents(admin, siteId, format, eventFilters(q));
    // El primer lote valida los filtros ANTES de enviar cabeceras.
    const first = await batches.next().catch(badFilter);
    res.status(200).set({
      "Content-Type":
        format === "csv" ? "text/csv; charset=utf-8" : "application/x-ndjson; charset=utf-8",
      "Content-Disposition": `attachment; filename="captcha-events.${format}"`,
      "Cache-Control": "no-store",
    });
    try {
      await pipeline(Readable.from(exportLines(format, batches, first)), res);
    } catch {
      // El cliente cortó o la base falló con las cabeceras ya enviadas: la respuesta queda trunca.
      res.destroy();
    }
  }

  /**
   * Borra la IP y el User-Agent en claro ya guardados en los eventos del sitio (queda el resto del
   * evento y su `ipH`). Auditado. Responde `{ cleared }` con la cantidad de eventos limpiados.
   */
  @Post(":siteId/events/clear-client-data")
  @HttpCode(200)
  @RequirePermissions("captcha:update")
  async clearClientData(
    @CurrentAdmin() admin: AdminPrincipal,
    @Param("siteId") siteId: string,
  ): Promise<{ cleared: number }> {
    return { cleared: await this.sites.clearClientData(admin, siteId) };
  }

  @Delete(":siteId")
  @HttpCode(204)
  @RequirePermissions("captcha:delete")
  async remove(
    @CurrentAdmin() admin: AdminPrincipal,
    @Param("siteId") siteId: string,
  ): Promise<void> {
    await this.sites.remove(admin, siteId);
  }
}
