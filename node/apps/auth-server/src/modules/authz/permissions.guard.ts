// Guard global de autorización (anti-BFLA). Patrón: guard con deny por defecto —
//   - `@Public()` pasa sin identidad;
//   - toda otra ruta DEBE declarar `@RequirePermissions(...)`; si no la declara, se deniega
//     (403) aunque el token sea válido: olvidar el decorador nunca abre una ruta;
//   - identidad: access token propio (Bearer o cookie BFF con CSRF + Origin) con la audiencia de
//     la API de administración; tokens ligados a DPoP no se aceptan acá (fallo cerrado);
//   - `@ClientAuth(...)`: la ruta acepta un API Client (Basic, x-api-key, Bearer M2M o GRS-1); sin
//     `@RequirePermissions` es solo de cliente; con ambos, `anyOf(userJwt, client)`: un Bearer se
//     intenta primero como usuario y, si no lo es, como cliente. `@RequireScopes` aplica al cliente;
//   - `@SelfService()`: autoservicio de cuenta; solo autentica (audiencia `selfApi.audience`) y
//     adjunta el `SelfPrincipal`: no hay permiso RBAC porque la ruta siempre actúa sobre el propio
//     usuario del token;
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
import type { Tenant, User } from "@prisma/client";
import type { Request } from "express";
import { IS_PUBLIC_KEY } from "../../common/decorators/public.decorator";
import { STEP_UP_KEY, type StepUpRequirement } from "../../common/decorators/step-up.decorator";
import { SELF_SERVICE_KEY } from "../../common/decorators/self-service.decorator";
import { SELF_PRINCIPAL_KEY, type SelfRequest } from "../../common/auth/self-principal";
import { evaluateStepUp, stepUpError } from "../../common/auth/step-up";
import { REQUIRED_PERMISSIONS_KEY } from "../../common/decorators/require-permissions.decorator";
import {
  CLIENT_AUTH_KEY,
  REQUIRED_SCOPES_KEY,
  type ClientAuthOptions,
  type RequiredScopes,
} from "../../common/decorators/client-auth.decorator";
import type { ClientAuthRequest } from "../../common/auth/client-principal";
import { PRINCIPAL_KEY, type PrincipalRequest } from "../../common/auth/principal";
import { OAuthError } from "../../common/oauth/oauth-error";
import { APP_CONFIG, type AppConfig } from "../../core/config";
import { ClockService } from "../../core/crypto/clock.service";
import { PrismaService } from "../../core/prisma/prisma.service";
import { ClientAuthenticator } from "../api-clients/client-authenticator.service";
import { scopeCovers } from "../api-clients/scopes";
import { AuditService } from "../audit/audit.service";
import { CsrfService } from "../session/csrf.service";
import { SessionCookiesService } from "../session/session-cookies.service";
import {
  AccessTokenVerifierService,
  type AccessClaims,
} from "../tokens/access-token-verifier.service";
import { AuthorizationService } from "./authorization.service";

const SAFE_METHODS = new Set(["GET", "HEAD", "OPTIONS"]);

/**
 * Permisos de plataforma con los que se resuelve un tenant ajeno SUSPENDIDO: solo reactivarlo
 * (`tenants:update`, el servicio limita el cuerpo a `status`) o eliminarlo (`tenants:delete`).
 * Cualquier otra operación sobre un tenant suspendido sigue siendo 404.
 */
const SUSPENDED_TENANT_PERMISSIONS = new Set(["tenants:update", "tenants:delete"]);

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
    private readonly clients: ClientAuthenticator,
    private readonly clock: ClockService,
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
    const clientOpts = this.reflector.getAllAndOverride<ClientAuthOptions | undefined>(
      CLIENT_AUTH_KEY,
      targets,
    );
    const stepUp = this.reflector.getAllAndOverride<StepUpRequirement | undefined>(
      STEP_UP_KEY,
      targets,
    );
    const req = context
      .switchToHttp()
      .getRequest<PrincipalRequest & ClientAuthRequest & SelfRequest>();
    if (this.reflector.getAllAndOverride<boolean | undefined>(SELF_SERVICE_KEY, targets) === true) {
      return this.authorizeSelf(req);
    }
    if (required === undefined || required.length === 0) {
      if (clientOpts === undefined) throw new ForbiddenException();
      return this.authorizeClient(context, req, clientOpts);
    }
    if (clientOpts === undefined) return this.authorizeUser(req, required, stepUp);
    // anyOf(userJwt, client): solo un Bearer puede ser de usuario; el resto es siempre de cliente.
    if (header(req.headers.authorization)?.toLowerCase().startsWith("bearer ") !== true) {
      return this.authorizeClient(context, req, clientOpts);
    }
    try {
      return await this.authorizeUser(req, required, stepUp);
    } catch (e) {
      if (!(e instanceof UnauthorizedException)) throw e;
      return this.authorizeClient(context, req, clientOpts);
    }
  }

  /** Identidad de máquina: autentica (4 modos), acota el tenant de la ruta y exige los scopes. */
  private async authorizeClient(
    context: ExecutionContext,
    req: ClientAuthRequest,
    opts: ClientAuthOptions,
  ): Promise<boolean> {
    const principal = await this.clients.authenticate(req, opts);
    const params = req.params as Record<string, string | undefined>;
    if (params.tenantId !== undefined && params.tenantId !== principal.tenantPublicId) {
      throw new NotFoundException(); // otro tenant: "no existe" (anti-BOLA)
    }
    const needed = this.reflector.getAllAndOverride<RequiredScopes | undefined>(
      REQUIRED_SCOPES_KEY,
      [context.getHandler(), context.getClass()],
    );
    if (needed === undefined) return true;
    const covered = (s: string): boolean => scopeCovers(principal.scopes, s);
    const ok = needed.match === "all" ? needed.scopes.every(covered) : needed.scopes.some(covered);
    if (ok) return true;
    await this.audit.recordSafe({
      scope: `tenant:${principal.tenantPublicId}`,
      tenantId: principal.tenantId,
      actor: `client:${principal.clientId}`,
      action: "client.access",
      resource: `${req.method} ${(req.route as { path?: string } | undefined)?.path ?? ""}`,
      outcome: "denied",
      reason: "SCOPE_MISSING",
    });
    throw new ForbiddenException();
  }

  /** Step-up (RFC 9470): `acr` mínimo y/o `auth_time` reciente; si no alcanza, 401 con el desafío. */
  private async assertStepUp(
    req: PrincipalRequest,
    claims: { acr: string | undefined; authTime: number | undefined },
    need: StepUpRequirement,
    actor: { tenantId: string; tenantPublicId: string; userPublicId: string },
  ): Promise<void> {
    const verdict = evaluateStepUp(claims, need, this.clock.nowSeconds());
    if (verdict.ok) return;
    await this.audit.recordSafe({
      scope: `tenant:${actor.tenantPublicId}`,
      tenantId: actor.tenantId,
      actor: `user:${actor.userPublicId}`,
      action: "admin.access",
      resource: `${req.method} ${(req.route as { path?: string } | undefined)?.path ?? ""}`,
      outcome: "denied",
      reason: verdict.acrOk ? "STEP_UP_STALE" : "STEP_UP_ACR",
    });
    throw stepUpError(need, verdict.acrOk);
  }

  /**
   * Identifica al usuario del token (Bearer o cookie BFF con CSRF + Origin) para una audiencia:
   * firma, sesión viva, sin DPoP, tenant de origen y usuario activos. Falla con 401.
   */
  private async identify(
    req: Request,
    audience: string,
  ): Promise<{ claims: AccessClaims & { sid: string }; home: Tenant; user: User }> {
    const { token, viaCookie } = this.extractToken(req);
    if (token === undefined) throw new UnauthorizedException();
    let claims;
    try {
      claims = await this.verifier.verify(token, audience);
    } catch (e) {
      if (e instanceof OAuthError) throw new UnauthorizedException();
      throw e;
    }
    const sid = claims.sid;
    if (claims.jkt !== undefined || sid === undefined) throw new UnauthorizedException();
    if (viaCookie && !SAFE_METHODS.has(req.method)) {
      // Autenticación por cookie: CSRF firmado ligado a la sesión + Origin (TOKENS §4).
      this.csrf.assertRequest(
        {
          csrfToken: header(req.headers["x-csrf-token"]),
          origin: header(req.headers.origin),
          secFetchSite: header(req.headers["sec-fetch-site"]),
        },
        sid,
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
    return { claims: { ...claims, sid }, home, user };
  }

  /** Autoservicio: el principal es el propio usuario del token en su tenant de origen. */
  private async authorizeSelf(req: SelfRequest): Promise<boolean> {
    const { claims, home, user } = await this.identify(req, this.config.selfApi.audience);
    req[SELF_PRINCIPAL_KEY] = {
      userId: user.id,
      userPublicId: user.publicId,
      tenantId: home.id,
      tenantPublicId: home.publicId,
      sessionId: claims.sid,
      acr: claims.acr,
      authTime: claims.authTime,
      ip: req.ip,
    };
    return true;
  }

  private async authorizeUser(
    req: PrincipalRequest,
    required: readonly string[],
    stepUp: StepUpRequirement | undefined,
  ): Promise<boolean> {
    const { claims, home, user } = await this.identify(req, this.config.adminApi.audience);

    const params = req.params as Record<string, string | undefined>;
    const requestedTenant = params.tenantId;
    const target =
      requestedTenant === undefined || requestedTenant === home.publicId
        ? home
        : await this.prisma.tenant.findFirst({
            where: {
              publicId: requestedTenant.slice(0, 64),
              status: { in: ["active", "suspended"] },
              deletedAt: null,
            },
          });
    if (
      target !== null &&
      target.status !== "active" &&
      !(
        (req.method === "PATCH" || req.method === "DELETE") &&
        required.every((p) => SUSPENDED_TENANT_PERMISSIONS.has(p))
      )
    ) {
      throw new NotFoundException(); // suspendido: solo se puede reactivar o eliminar
    }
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
    if (stepUp !== undefined) {
      await this.assertStepUp(req, claims, stepUp, {
        tenantId: target.id,
        tenantPublicId: target.publicId,
        userPublicId: user.publicId,
      });
    }
    req[PRINCIPAL_KEY] = {
      userId: user.id,
      userPublicId: user.publicId,
      homeTenantId: home.id,
      tenantId: target.id,
      tenantPublicId: target.publicId,
      sessionId: claims.sid,
      ip: req.ip,
      acr: claims.acr,
      authTime: claims.authTime,
    };
    return true;
  }

  private extractToken(req: Request): { token: string | undefined; viaCookie: boolean } {
    const auth = header(req.headers.authorization);
    if (auth !== undefined) {
      const match = /^Bearer ([A-Za-z0-9._~+/=-]{20,16384})$/.exec(auth);
      return { token: match?.[1], viaCookie: false };
    }
    return { token: this.cookies.read(header(req.headers.cookie)).access, viaCookie: true };
  }
}
