// Branding por tenant y de plataforma. Patrón: proyección de salida con whitelist + servicio de
// escritura validado. Público (login-ui, admin-console, widget): `GET /v1/tenants/:slug/branding` y
// `GET /v1/platform/branding` devuelven solo lo declarado público y revalidado (ver
// `branding-schema.ts`); un `settings` mal formado no inyecta nada. Tenant inexistente o inactivo:
// 404 (no se distingue). Administración: el PUT reemplaza el documento completo, lo valida (422 con
// razones cerradas: contraste AA, allowlist de fuentes, https, rangos) y lo deja en
// `Tenant.settings.branding` o en `platform_setting` (clave `branding`), con auditoría de datos.
import { Inject, Injectable, NotFoundException } from "@nestjs/common";
import type { Prisma } from "@prisma/client";
import type { AdminPrincipal } from "../../common/auth/principal";
import { PolicyViolationException } from "../../common/http/problem.exceptions";
import { APP_CONFIG, type AppConfig } from "../../core/config";
import { PrismaService } from "../../core/prisma/prisma.service";
import { AuditService } from "../audit/audit.service";
import { PlatformSettingsService } from "../platform-settings/platform-settings.service";
import {
  type BrandingContext,
  type BrandingDoc,
  type ScreenId,
  type ScreenTokens,
  projectBrandingDoc,
  resolveScreen,
  validateBranding,
} from "./branding-schema";
import { settingsSection, updateTenantSettings } from "./tenant-settings";
import { TenantService } from "./tenant.service";

/** Salida pública: el documento sin los textos de notificación (solo los usa el servidor). */
export type PublicDoc = Omit<BrandingDoc, "notificationTexts">;

export interface Branding extends PublicDoc {
  readonly slug: string;
  readonly name: string;
  /** Con `?screen=`: tokens de esa pantalla ya mezclados sobre el global. */
  readonly screen?: ScreenId;
  readonly resolved?: ScreenTokens;
}

export interface PlatformBranding extends PublicDoc {
  readonly screen?: ScreenId;
  readonly resolved?: ScreenTokens;
}

export const PLATFORM_BRANDING_KEY = "branding";

/** Quita lo que solo usa el servidor (los textos de notificación). */
function strip(doc: BrandingDoc): PublicDoc {
  const rest: Record<string, unknown> = { ...doc };
  delete rest.notificationTexts;
  return rest;
}

/** Proyección pura (testeable): `settings.branding` del tenant a lo público y validado. */
export function projectBranding(
  slug: string,
  name: string,
  settings: unknown,
  ctx: BrandingContext = { fontOrigins: [] },
): Branding {
  return { slug, name, ...strip(projectBrandingDoc(settingsSection(settings, "branding"), ctx)) };
}

const json = (v: unknown): Prisma.InputJsonObject =>
  JSON.parse(JSON.stringify(v)) as Prisma.InputJsonObject;

@Injectable()
export class BrandingService {
  constructor(
    @Inject(APP_CONFIG) private readonly config: AppConfig,
    private readonly tenants: TenantService,
    private readonly prisma: PrismaService,
    private readonly platform: PlatformSettingsService,
    private readonly audit: AuditService,
  ) {}

  private get ctx(): BrandingContext {
    return { fontOrigins: this.config.branding.fontOrigins };
  }

  // ------------------------------------------------------------ público

  async forSlug(slug: string, screen?: ScreenId): Promise<Branding> {
    const tenant = await this.tenants.findActiveBySlug(slug);
    if (tenant === null) throw new NotFoundException();
    const base = projectBranding(tenant.slug, tenant.name, tenant.settings, this.ctx);
    return screen === undefined ? base : { ...base, screen, resolved: resolveScreen(base, screen) };
  }

  async forPlatform(screen?: ScreenId): Promise<PlatformBranding> {
    const doc = strip(projectBrandingDoc(await this.platform.get(PLATFORM_BRANDING_KEY), this.ctx));
    return screen === undefined ? doc : { ...doc, screen, resolved: resolveScreen(doc, screen) };
  }

  // ------------------------------------------------------------ administración

  /** Documento guardado del tenant (con los textos de notificación), ya revalidado. */
  async getTenantDoc(tenantId: string): Promise<BrandingDoc> {
    const row = await this.prisma.tenant.findFirst({ where: { id: tenantId, deletedAt: null } });
    if (row === null) throw new NotFoundException();
    return projectBrandingDoc(settingsSection(row.settings, "branding"), this.ctx);
  }

  /** Documento guardado de la plataforma, revalidado (el mismo que usa la proyección pública). */
  async getPlatformDoc(): Promise<BrandingDoc> {
    return projectBrandingDoc(await this.platform.get(PLATFORM_BRANDING_KEY), this.ctx);
  }

  async putTenant(admin: AdminPrincipal, input: unknown): Promise<BrandingDoc> {
    const doc = this.validated(input);
    const updated = await updateTenantSettings(this.prisma, admin.tenantId, (current) => ({
      ...(current as Prisma.InputJsonObject),
      branding: json(doc),
    }));
    if (updated === null) throw new NotFoundException();
    await this.audit.recordSafe({
      scope: `tenant:${admin.tenantPublicId}`,
      tenantId: admin.tenantId,
      actor: `user:${admin.userPublicId}`,
      action: "admin.branding.update",
      resource: `tenant:${admin.tenantPublicId}`,
      outcome: "success",
    });
    return doc;
  }

  async putPlatform(admin: AdminPrincipal, input: unknown): Promise<BrandingDoc> {
    const doc = this.validated(input);
    await this.platform.put(PLATFORM_BRANDING_KEY, json(doc));
    await this.audit.recordSafe({
      scope: `tenant:${admin.tenantPublicId}`,
      tenantId: admin.tenantId,
      actor: `user:${admin.userPublicId}`,
      action: "admin.platform.branding.update",
      resource: "platform:branding",
      outcome: "success",
    });
    return doc;
  }

  private validated(input: unknown): BrandingDoc {
    const { reasons, doc } = validateBranding(input, this.ctx);
    if (reasons.length > 0) throw new PolicyViolationException("BRANDING_INVALID", reasons);
    return doc;
  }
}
