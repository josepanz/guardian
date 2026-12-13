// Branding por API de administración: del tenant (`GET/PUT /v1/admin/tenants/:tenantId/branding`) y
// de la plataforma (`PUT /v1/admin/platform/branding`, que consume la admin-console; la lectura es
// la pública `GET /v1/platform/branding`). Capa `api`: solo HTTP; el PUT reemplaza el documento
// completo y se valida en el servicio (422 con razones cerradas).
import { Body, Controller, Get, HttpCode, Put } from "@nestjs/common";
import { IsOptional } from "class-validator";
import { CurrentAdmin, type AdminPrincipal } from "../../common/auth/principal";
import { RequirePermissions } from "../../common/decorators/require-permissions.decorator";
import type { BrandingDoc } from "../../modules/tenants/branding-schema";
import { BrandingService } from "../../modules/tenants/branding.service";

/**
 * Las claves de primer nivel se declaran para que el pipe global (whitelist) las deje pasar; su
 * contenido (tipos, rangos, contraste, orígenes) lo valida `validateBranding` con razones cerradas.
 */
export class BrandingDto {
  @IsOptional() logoUrl?: unknown;
  @IsOptional() faviconUrl?: unknown;
  @IsOptional() primaryColor?: unknown;
  @IsOptional() accentColor?: unknown;
  @IsOptional() palette?: unknown;
  @IsOptional() colorScheme?: unknown;
  @IsOptional() radius?: unknown;
  @IsOptional() fontFamily?: unknown;
  @IsOptional() fontCssUrl?: unknown;
  @IsOptional() spacing?: unknown;
  @IsOptional() shadow?: unknown;
  @IsOptional() buttonStyle?: unknown;
  @IsOptional() logoPosition?: unknown;
  @IsOptional() texts?: unknown;
  @IsOptional() screens?: unknown;
  @IsOptional() notificationTexts?: unknown;
}

@Controller("v1/admin/tenants/:tenantId/branding")
export class AdminTenantBrandingController {
  constructor(private readonly branding: BrandingService) {}

  @Get()
  @RequirePermissions("branding:read")
  get(@CurrentAdmin() admin: AdminPrincipal): Promise<BrandingDoc> {
    return this.branding.getTenantDoc(admin.tenantId);
  }

  @Put()
  @HttpCode(200)
  @RequirePermissions("branding:update")
  put(@CurrentAdmin() admin: AdminPrincipal, @Body() dto: BrandingDto): Promise<BrandingDoc> {
    return this.branding.putTenant(admin, Object.fromEntries(Object.entries(dto)));
  }
}

@Controller("v1/admin/platform/branding")
export class AdminPlatformBrandingController {
  constructor(private readonly branding: BrandingService) {}

  /** Documento guardado de la plataforma (la lectura pública es `GET /v1/platform/branding`). */
  @Get()
  @RequirePermissions("platform-settings:read")
  get(): Promise<BrandingDoc> {
    return this.branding.getPlatformDoc();
  }

  @Put()
  @HttpCode(200)
  @RequirePermissions("platform-settings:update")
  put(@CurrentAdmin() admin: AdminPrincipal, @Body() dto: BrandingDto): Promise<BrandingDoc> {
    return this.branding.putPlatform(admin, Object.fromEntries(Object.entries(dto)));
  }
}
