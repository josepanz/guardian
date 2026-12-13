// Branding público (tenant y plataforma). Capa `api`. Cache corto y público: no hay datos
// sensibles ni cookies; el slug de un tenant activo es público por diseño. `?screen=<screenId>`
// agrega los tokens de esa pantalla mezclados sobre el global (`resolved`).
import { Controller, Get, Header, Param, Query } from "@nestjs/common";
import { IsIn, IsOptional } from "class-validator";
import { Public } from "../common/decorators/public.decorator";
import { SCREEN_IDS, type ScreenId } from "../modules/tenants/branding-schema";
import {
  BrandingService,
  type Branding,
  type PlatformBranding,
} from "../modules/tenants/branding.service";

export class BrandingQuery {
  @IsOptional()
  @IsIn(SCREEN_IDS)
  screen?: ScreenId;
}

@Public()
@Controller("v1/tenants")
export class TenantBrandingController {
  constructor(private readonly branding: BrandingService) {}

  @Get(":slug/branding")
  @Header("Cache-Control", "public, max-age=60")
  get(@Param("slug") slug: string, @Query() q: BrandingQuery): Promise<Branding> {
    return this.branding.forSlug(slug.slice(0, 64), q.screen);
  }
}

@Public()
@Controller("v1/platform")
export class PlatformBrandingController {
  constructor(private readonly branding: BrandingService) {}

  @Get("branding")
  @Header("Cache-Control", "public, max-age=60")
  get(@Query() q: BrandingQuery): Promise<PlatformBranding> {
    return this.branding.forPlatform(q.screen);
  }
}
