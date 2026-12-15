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
import { CurrentAdmin, type AdminPrincipal } from "../../common/auth/principal";
import { RequirePermissions } from "../../common/decorators/require-permissions.decorator";
import type { Page } from "../../modules/admin/admin-support";
import {
  EVENT_OUTCOMES,
  type EventOutcome,
  type EventsPage,
} from "../../modules/captcha/captcha-events.service";
import type { MetricBucketView } from "../../modules/captcha/captcha-metrics.service";
import { ACTION_RE } from "../../modules/captcha/captcha.types";
import { BROWSERS, OSES } from "../../modules/captcha/ua";
import { CaptchaSiteService, type SiteView } from "../../modules/captcha/captcha-site.service";
import { AdminVisibilityService } from "../../modules/admin/admin-visibility.service";
import { IncludeDeletedQuery } from "./admin-dto";

const ACTION = new RegExp(ACTION_RE);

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

export class UpdateQuery {
  /** `true`: valida y devuelve el resultado sin escribir. */
  @IsOptional()
  @IsIn(["true", "false"])
  dryRun?: "true" | "false";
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
    @Query() q: IncludeDeletedQuery,
  ): Promise<Page<SiteView>> {
    return this.sites.list(admin.tenantId, await this.visibility.options(admin, q));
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

  @Post(":siteId/rotate-secret")
  @HttpCode(200)
  @RequirePermissions("captcha:update")
  async rotateSecret(
    @CurrentAdmin() admin: AdminPrincipal,
    @Param("siteId") siteId: string,
  ): Promise<unknown> {
    const { site, secret } = await this.sites.rotateSecret(admin, siteId);
    return { ...site, secret };
  }

  @Post(":siteId/rotate-sitekey")
  @HttpCode(200)
  @RequirePermissions("captcha:update")
  rotateSiteKey(
    @CurrentAdmin() admin: AdminPrincipal,
    @Param("siteId") siteId: string,
  ): Promise<SiteView> {
    return this.sites.rotateSiteKey(admin, siteId);
  }

  @Get(":siteId/metrics")
  @RequirePermissions("captcha:read")
  metrics(
    @CurrentAdmin() admin: AdminPrincipal,
    @Param("siteId") siteId: string,
    @Query() q: MetricsQuery,
  ): Promise<readonly MetricBucketView[]> {
    return this.sites.metricsOf(admin.tenantId, siteId, q.hours ?? 24, {
      action: q.action,
      hostname: q.hostname,
      browser: q.browser,
      os: q.os,
    });
  }

  /** Log de eventos del sitio, más nuevos primero (paginado por cursor, máx. 100 por página). */
  @Get(":siteId/events")
  @RequirePermissions("captcha:read")
  events(
    @CurrentAdmin() admin: AdminPrincipal,
    @Param("siteId") siteId: string,
    @Query() q: EventsQuery,
  ): Promise<EventsPage> {
    return this.sites.eventsOf(admin.tenantId, siteId, {
      outcomes: q.outcome,
      hostname: q.hostname,
      action: q.action,
      from: q.from === undefined ? undefined : new Date(q.from),
      to: q.to === undefined ? undefined : new Date(q.to),
      sameIpAs: q.sameIpAs,
      cursor: q.cursor,
      limit: q.limit,
    });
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
