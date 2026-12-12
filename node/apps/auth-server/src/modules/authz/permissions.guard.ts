// Guard global de autorización (anti-BFLA). Patrón: guard con deny por defecto —
//   - `@Public()` pasa sin identidad;
//   - toda otra ruta DEBE declarar `@RequirePermissions(...)`; si no la declara, se deniega
//     (403) aunque el token sea válido: olvidar el decorador nunca abre una ruta;
//   - identidad: access token propio (Bearer o cookie BFF con CSRF + Origin) con la audiencia de
//     la API de administración; tokens ligados a DPoP no se aceptan acá (fallo cerrado);
//   - tenant objetivo: `:tenantId` de la ruta (id público) o el tenant de origen del usuario;
//     sin membresía el tenant "no existe" (404, anti-BOLA); con membresía se evalúan permisos
//     RBAC + ABAC y la falta de permiso es 403, auditada.
import {
  type CanActivate,
  type ExecutionContext,
  ForbiddenException,
  Injectable,
  Inject,
  NotFoundException,
  UnauthorizedException,
} from "@nestjs/common";
import { Reflector } from "@nestjs/core";
import type { Request } from "express";
import { IS_PUBLIC_KEY } from "../../common/decorators/public.decorator";
import { REQUIRED_PERMISSIONS_KEY } from "../../common/decorators/require-permissions.decorator";
import { PRINCIPAL_KEY, type PrincipalRequest } from "../../common/auth/principal";
import { OAuthError } from "../../common/oauth/oauth-error";
import { APP_CONFIG, type AppConfig } from "../../core/config";
import { PrismaService } from "../../core/prisma/prisma.service";
import { AuditService } from "../audit/audit.service";
import { CsrfService } from "../session/csrf.service";
import { SessionCookiesService } from "../session/session-cookies.service";
import { AccessTokenVerifierService } from "../tokens/access-token-verifier.service";
import { AuthorizationService } from "./authorization.service";

const SAFE_METHODS = new Set(["GET", "HEAD", "OPTIONS"]);

const header = (v: string | string[] | undefined): string | undefined =>
  typeof v === "string" ? v : undefined;

@Injectable()
export class PermissionsGuard implements CanActivate {
  constructor(
    @Inject(APP_CONFIG) private readonly config: AppConfig,
    private readonly reflector: Reflector,
    private readonly prisma: PrismaService,
    private readonly verifier: AccessTokenVerifierService,
    private readonly cookies: SessionCookiesService,
    private readonly csrf: CsrfService,
    private readonly authz: AuthorizationService,
    private readonly audit: AuditService,
  ) {}

  async canActivate(context: ExecutionContext): Promise<boolean> {
    const targets = [context.getHandler(), context.getClass()];
    if (this.reflector.getAllAndOverride<boolean | undefined>(IS_PUBLIC_KEY, targets) === true) {
      return true;
    }
    const required = this.reflector.getAllAndOverride<readonly string[] | undefined>(
      REQUIRED_PERMISSIONS_KEY,
      targets,
    );
    if (required === undefined || required.length === 0) throw new ForbiddenException();

    const req = context.switchToHttp().getRequest<PrincipalRequest>();
    const { token, viaCookie } = this.extractToken(req);
    if (token === undefined) throw new UnauthorizedException();
    let claims;
    try {
      claims = await this.verifier.verify(token, this.config.adminApi.audience);
    } catch (e) {
      if (e instanceof OAuthError) throw new UnauthorizedException();
      throw e;
    }
    if (claims.jkt !== undefined || claims.sid === undefined) throw new UnauthorizedException();
    if (viaCookie && !SAFE_METHODS.has(req.method)) {
      // Autenticación por cookie: CSRF firmado ligado a la sesión + Origin (TOKENS §4).
      this.csrf.assertRequest(
        {
          csrfToken: header(req.headers["x-csrf-token"]),
          origin: header(req.headers.origin),
          secFetchSite: header(req.headers["sec-fetch-site"]),
        },
        claims.sid,
        this.csrf.interactionOrigins(),
      );
    }
    const home = await this.prisma.tenant.findFirst({
      where: { publicId: claims.tenantPublicId, status: "active", deletedAt: null },
    });
    const user = await this.prisma.user.findFirst({
      where: {
        publicId: claims.token.sub,
        ...(home === null ? {} : { tenantId: home.id }),
        status: "active",
        deletedAt: null,
      },
    });
    if (home === null || user === null) throw new UnauthorizedException();

    const params = req.params as Record<string, string | undefined>;
    const requestedTenant = params.tenantId;
    const target =
      requestedTenant === undefined || requestedTenant === home.publicId
        ? home
        : await this.prisma.tenant.findFirst({
            where: { publicId: requestedTenant.slice(0, 64), status: "active", deletedAt: null },
          });
    const member =
      target === null
        ? null
        : await this.prisma.tenantMembership.findFirst({
            where: { tenantId: target.id, userId: user.id },
          });
    if (target === null || member === null) throw new NotFoundException(); // inexistente o ajeno

    const ownerPublicId = params.userId;
    const allowed = await this.authz.hasPermissions(user.id, target.id, required, {
      tenantPublicId: target.publicId,
      subjectPublicId: user.publicId,
      ownerPublicId,
      ip: req.ip,
    });
    if (!allowed) {
      await this.audit.recordSafe({
        scope: `tenant:${target.publicId}`,
        tenantId: target.id,
        actor: `user:${user.publicId}`,
        action: "admin.access",
        resource: `${req.method} ${(req.route as { path?: string } | undefined)?.path ?? ""}`,
        outcome: "denied",
        reason: "PERMISSION_DENIED",
      });
      throw new ForbiddenException();
    }
    req[PRINCIPAL_KEY] = {
      userId: user.id,
      userPublicId: user.publicId,
      homeTenantId: home.id,
      tenantId: target.id,
      tenantPublicId: target.publicId,
      sessionId: claims.sid,
      ip: req.ip,
    };
    return true;
  }

  private extractToken(req: Request): { token: string | undefined; viaCookie: boolean } {
    const auth = header(req.headers.authorization);
    if (auth !== undefined) {
      const match = /^Bearer ([A-Za-z0-9._~+/=-]{20,4096})$/.exec(auth);
      return { token: match?.[1], viaCookie: false };
    }
    return { token: this.cookies.read(header(req.headers.cookie)).access, viaCookie: true };
  }
}
