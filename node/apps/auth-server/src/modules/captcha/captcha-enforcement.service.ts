// Exigencia de captcha por tenant (login, registro y reset). Patrón: política por sitio — un sitio
// activo del tenant con la acción en `enforcedActions` la exige; si ningún sitio la declara, la
// acción no pide captcha (funcionalidad apagada para ese tenant, no configuración ausente). Con
// política activa todo defecto rechaza (fallo cerrado): sin token, token inválido, vencido, de otro
// sitio, de otra acción, de otro host o ya usado. El token se consume en el acto (un solo uso).
import { ForbiddenException, Injectable } from "@nestjs/common";
import type { CaptchaSite } from "@prisma/client";
import { PrismaService } from "../../core/prisma/prisma.service";
import { CaptchaService } from "./captcha.service";
import { readSiteConfig } from "./site-config";

export interface TenantCaptchaPolicy {
  /** Sitekey pública que debe usar la interfaz para cada acción exigida. */
  readonly actions: Readonly<Record<string, { readonly siteKey: string }>>;
}

@Injectable()
export class CaptchaEnforcementService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly captcha: CaptchaService,
  ) {}

  private async enforcedSites(tenantId: string): Promise<Map<string, CaptchaSite>> {
    const sites = await this.prisma.captchaSite.findMany({
      where: { tenantId, status: "active" },
      orderBy: { id: "asc" },
    });
    const byAction = new Map<string, CaptchaSite>();
    for (const site of sites) {
      for (const action of readSiteConfig(site.config).enforcedActions) {
        if (!byAction.has(action)) byAction.set(action, site);
      }
    }
    return byAction;
  }

  async policyFor(tenantId: string): Promise<TenantCaptchaPolicy> {
    const actions: Record<string, { siteKey: string }> = {};
    for (const [action, site] of await this.enforcedSites(tenantId)) {
      actions[action] = { siteKey: site.siteKey };
    }
    return { actions };
  }

  async enforce(
    tenantId: string,
    action: string,
    token: string | undefined,
    ip: string | undefined,
    userAgent?: string,
  ): Promise<void> {
    const site = (await this.enforcedSites(tenantId)).get(action);
    if (site === undefined) return;
    if (token === undefined || token === "" || token.length > 4096) throw new ForbiddenException();
    const outcome = await this.captcha.consumeToken(site, token, { ip, action, userAgent });
    if (!outcome.ok) throw new ForbiddenException();
  }
}
