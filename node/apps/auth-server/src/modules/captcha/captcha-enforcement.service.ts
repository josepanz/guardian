// Exigencia de captcha por tenant (login, registro y reset). Patrón: política por sitio — un sitio
// activo del tenant con la acción en `enforcedActions` la exige; si ningún sitio la declara, la
// acción no pide captcha (funcionalidad apagada para ese tenant, no configuración ausente). Con
// política activa todo defecto rechaza (fallo cerrado): sin token, token inválido, vencido, de otro
// sitio, de otra acción, de otro host o ya usado. El token se consume en el acto (un solo uso).
// Resguardo del login propio: un sitio guardado antes de la validación que no admite el host de la
// login-ui o que dibuja el proveedor en la página host se IGNORA (con un aviso por sitio), así un
// sitio pensado para otro producto no deja afuera a los operadores de la consola.
import { ForbiddenException, Inject, Injectable, Logger } from "@nestjs/common";
import type { CaptchaSite } from "@prisma/client";
import { APP_CONFIG, type AppConfig } from "../../core/config";
import { PrismaService } from "../../core/prisma/prisma.service";
import { CaptchaService } from "./captcha.service";
import { loginUiGuardProblems, loginUiHostOf, readSiteConfig } from "./site-config";

export interface TenantCaptchaPolicy {
  /** Sitekey pública que debe usar la interfaz para cada acción exigida. */
  readonly actions: Readonly<Record<string, { readonly siteKey: string }>>;
}

@Injectable()
export class CaptchaEnforcementService {
  private readonly logger = new Logger(CaptchaEnforcementService.name);
  private readonly loginUiHost: string;
  /** Sitios ya avisados (un `warn` por sitio y proceso). */
  private readonly warned = new Set<string>();

  constructor(
    @Inject(APP_CONFIG) config: AppConfig,
    private readonly prisma: PrismaService,
    private readonly captcha: CaptchaService,
  ) {
    this.loginUiHost = loginUiHostOf(config.oauth.loginUiUrl);
  }

  private async enforcedSites(tenantId: string): Promise<Map<string, CaptchaSite>> {
    const sites = await this.prisma.captchaSite.findMany({
      where: { tenantId, status: "active" },
      orderBy: { id: "asc" },
    });
    const byAction = new Map<string, CaptchaSite>();
    for (const site of sites) {
      const config = readSiteConfig(site.config);
      const problems = loginUiGuardProblems(config, site.allowedHosts, this.loginUiHost);
      if (problems.length > 0) {
        this.warnIgnored(site, problems);
        continue;
      }
      for (const action of config.enforcedActions) {
        if (!byAction.has(action)) byAction.set(action, site);
      }
    }
    return byAction;
  }

  private warnIgnored(site: CaptchaSite, problems: readonly string[]): void {
    if (this.warned.has(site.publicId)) return;
    this.warned.add(site.publicId);
    this.logger.warn(
      `sitio de captcha ${site.publicId} ignorado para el login propio (${problems.join(", ")}): corregir hostnames o providerRender`,
    );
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
