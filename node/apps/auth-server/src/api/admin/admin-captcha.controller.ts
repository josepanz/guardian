// API de administración de sitios de captcha (`/v1/admin/tenants/:tenantId/captcha-sites`). Cada ruta
// declara `@RequirePermissions`. La secreta del sitio solo se devuelve al crear o al rotar, una vez.
import {
  Body,
  Controller,
  Delete,
  Get,
  HttpCode,
  Param,
  Patch,
  Post,
  Query,
  Res,
} from "@nestjs/common";
import { Type } from "class-transformer";
import {
  ArrayMaxSize,
  ArrayMinSize,
  IsArray,
  IsIn,
  IsInt,
  IsObject,
  IsOptional,
  IsString,
  Length,
  Max,
  MaxLength,
  Min,
} from "class-validator";
import type { Response } from "express";
import { CurrentAdmin, type AdminPrincipal } from "../../common/auth/principal";
import { RequirePermissions } from "../../common/decorators/require-permissions.decorator";
import type { Page } from "../../modules/admin/admin-support";
import type { MetricBucketView } from "../../modules/captcha/captcha-metrics.service";
import { CaptchaSiteService, type SiteView } from "../../modules/captcha/captcha-site.service";
import { AdminVisibilityService } from "../../modules/admin/admin-visibility.service";
import { IncludeDeletedQuery } from "./admin-dto";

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
}

export class MetricsQuery {
  @IsOptional()
  @Type(() => Number)
  @IsInt()
  @Min(1)
  @Max(720)
  hours?: number;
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
  get(@CurrentAdmin() admin: AdminPrincipal, @Param("siteId") siteId: string): Promise<SiteView> {
    return this.sites.get(admin.tenantId, siteId);
  }

  @Patch(":siteId")
  @RequirePermissions("captcha:update")
  update(
    @CurrentAdmin() admin: AdminPrincipal,
    @Param("siteId") siteId: string,
    @Body() dto: UpdateCaptchaSiteDto,
  ): Promise<SiteView> {
    return this.sites.update(admin, siteId, dto);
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
    return this.sites.metricsOf(admin.tenantId, siteId, q.hours ?? 24);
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
