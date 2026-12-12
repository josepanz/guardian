// Branding por tenant para login-ui (`GET /v1/tenants/:slug/branding`). Patrón: proyección de
// salida con whitelist — solo se expone lo declarado público (nombre, logo, colores, textos) y se
// valida cada valor (colores hex, logo https, textos acotados) para que un `settings` mal formado
// no inyecte nada en la UI. Tenant inexistente o inactivo: 404 (no se distingue).
import { Injectable, NotFoundException } from "@nestjs/common";
import { TenantService } from "./tenant.service";

export interface Branding {
  readonly slug: string;
  readonly name: string;
  readonly logoUrl?: string;
  readonly primaryColor?: string;
  readonly accentColor?: string;
  readonly texts?: Readonly<Record<string, Readonly<Record<string, string>>>>;
}

const HEX = /^#[0-9a-fA-F]{6}$/;
const LANG = /^[a-z]{2}$/;
const TEXT_KEYS = ["loginTitle", "loginSubtitle", "consentTitle", "footer"];

function obj(v: unknown): Readonly<Record<string, unknown>> | undefined {
  return typeof v === "object" && v !== null && !Array.isArray(v)
    ? (v as Readonly<Record<string, unknown>>)
    : undefined;
}

/** Proyección pura (testeable): `settings.branding` del tenant a lo público y validado. */
export function projectBranding(slug: string, name: string, settings: unknown): Branding {
  const b = obj(obj(settings)?.branding);
  const logo = b?.logoUrl;
  const primary = b?.primaryColor;
  const accent = b?.accentColor;
  const texts: Record<string, Record<string, string>> = {};
  const rawTexts = obj(b?.texts);
  for (const [lang, bundle] of Object.entries(rawTexts ?? {})) {
    const entries = obj(bundle);
    if (!LANG.test(lang) || entries === undefined) continue;
    const clean: Record<string, string> = {};
    for (const key of TEXT_KEYS) {
      const v = entries[key];
      if (typeof v === "string" && v.length > 0 && v.length <= 200) clean[key] = v;
    }
    if (Object.keys(clean).length > 0) texts[lang] = clean;
  }
  return {
    slug,
    name,
    ...(typeof logo === "string" && /^https:\/\/[^\s"'<>]+$/.test(logo) ? { logoUrl: logo } : {}),
    ...(typeof primary === "string" && HEX.test(primary) ? { primaryColor: primary } : {}),
    ...(typeof accent === "string" && HEX.test(accent) ? { accentColor: accent } : {}),
    ...(Object.keys(texts).length > 0 ? { texts } : {}),
  };
}

@Injectable()
export class BrandingService {
  constructor(private readonly tenants: TenantService) {}

  async forSlug(slug: string): Promise<Branding> {
    const tenant = await this.tenants.findActiveBySlug(slug);
    if (tenant === null) throw new NotFoundException();
    return projectBranding(tenant.slug, tenant.name, tenant.settings);
  }
}
