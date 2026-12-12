// Branding público por tenant para login-ui. Capa `api`. Cache corto y público: no hay datos
// sensibles ni cookies; el slug de un tenant activo es público por diseño.
import { Controller, Get, Header, Param } from "@nestjs/common";
import { Public } from "../common/decorators/public.decorator";
import { BrandingService, type Branding } from "../modules/tenants/branding.service";

@Public()
@Controller("v1/tenants")
export class TenantBrandingController {
  constructor(private readonly branding: BrandingService) {}

  @Get(":slug/branding")
  @Header("Cache-Control", "public, max-age=60")
  get(@Param("slug") slug: string): Promise<Branding> {
    return this.branding.forSlug(slug.slice(0, 64));
  }
}
