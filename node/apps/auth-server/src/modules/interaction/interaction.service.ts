// Interacción de login y consentimiento de `/oauth2/authorize`. Patrón: máquina de estados
// persistida (`pending` -> `authenticated` -> `completed`) con `interaction_id` opaco (solo su
// HMAC en la base). La UI hospedada (login-ui) NUNCA ve códigos ni secretos: después del login
// y del consentimiento navega a `/oauth2/authorize/resume`, donde el servidor emite el código y
// redirige al cliente. El paso final es atómico (`updateMany where status = authenticated`).
// SSO de navegador: con la cookie de sesión del auth-server `begin` resuelve `prompt=none` y
// `max_age` sin pedir credenciales (OIDC Core §3.1.2.1): crea la interacción ya autenticada y
// salta a consentimiento o a `resume`; sin sesión válida, `prompt=none` falla con `login_required`.
// MFA y step-up (RFC 9470): tras el primer factor la interacción queda `pending` con el usuario
// pendiente (`pendingUserId`) hasta que un segundo factor verifique (módulo mfa-flow); recién ahí
// se crea la sesión, con `amr` y `acr` reales. Si `acr_values` pide más que la sesión SSO, se abre
// una interacción de step-up (ya con usuario pendiente) en lugar de reutilizarla.
import { Inject, Injectable, NotFoundException, UnauthorizedException } from "@nestjs/common";
import type { Client, OAuthInteraction, Tenant, User } from "@prisma/client";
import { RateLimitedException } from "../../common/http/problem.exceptions";
import { OAuthError } from "../../common/oauth/oauth-error";
import { APP_CONFIG, type AppConfig } from "../../core/config";
import { ClockService } from "../../core/crypto/clock.service";
import { PrismaService } from "../../core/prisma/prisma.service";
import { AuditService } from "../audit/audit.service";
import { providerOf, type FederationProvider } from "../federation/federation-provider";
import { asConfig } from "../identity/source-config";
import { AuthenticationService } from "../identity/authentication.service";
import { ACR_MFA, acrFromAmr, acrLevel, requestedAcrLevel } from "../mfa/acr";
import { clientRequiresMfa, parseClientMfa } from "../mfa/mfa-policy";
import { MfaService } from "../mfa/mfa.service";
import { OpaqueTokenService } from "../oauth/opaque-token.service";
import { isSubset, parseScopes } from "../oauth/params";
import { SessionService } from "../session/session.service";
import { SsoService, type IssuedSso } from "../session/sso.service";
import { parseAuthSettings } from "../tenants/auth-settings";
import { TenantService } from "../tenants/tenant.service";
import {
  AccountNoticesService,
  hasLoginNotice,
  type AccountNotices,
} from "../users/account-notices.service";
import {
  AuthorizeRedirectError,
  AuthorizeRequestService,
  readAuthorizeParams,
  type AuthorizeParams,
} from "./authorize-request.service";

export interface LoadedInteraction {
  /** El `interaction_id` opaco tal como lo presentó la pantalla. */
  readonly rawId: string;
  readonly row: OAuthInteraction;
  readonly client: Client;
  readonly tenant: Tenant;
  readonly params: AuthorizeParams;
}

export interface InteractionView {
  readonly step: "login" | "mfa" | "enroll" | "consent";
  /** La interacción reautentica una sesión existente con un segundo factor (RFC 9470). */
  readonly stepUp: boolean;
  readonly tenant: { readonly slug: string; readonly name: string };
  readonly client: { readonly name: string };
  readonly scopes: readonly string[];
  /** La interacción autoriza un dispositivo (RFC 8628): la pantalla lo aclara al consentir. */
  readonly device: boolean;
  /** Fuentes de federación habilitadas (botones "continuar con..."). */
  readonly federation: readonly {
    readonly id: string;
    readonly name: string;
    /** Solo en Google y Apple: la pantalla muestra su botón de marca. */
    readonly provider?: FederationProvider;
  }[];
  /** El tenant permite entrar sin contraseña con una passkey (solo en el paso `login`). */
  readonly passkeyLogin: boolean;
}

/** Resultado de un login: el siguiente paso de la UI y, si aplica, la cookie SSO a fijar. */
export interface LoginResult {
  readonly next: InteractionNext;
  readonly sso?: IssuedSso;
}

export type InteractionNext =
  | { readonly next: "mfa" }
  | { readonly next: "consent" }
  /** Aviso no bloqueante posterior al login (contraseña por vencer, nombre faltante). */
  | { readonly next: "notice" }
  | { readonly next: "resume"; readonly resumeUrl: string }
  | { readonly next: "redirect"; readonly redirectUrl: string };

@Injectable()
export class InteractionService {
  constructor(
    @Inject(APP_CONFIG) private readonly config: AppConfig,
    private readonly prisma: PrismaService,
    private readonly clock: ClockService,
    private readonly opaque: OpaqueTokenService,
    private readonly sessions: SessionService,
    private readonly authn: AuthenticationService,
    private readonly tenants: TenantService,
    private readonly validator: AuthorizeRequestService,
    private readonly audit: AuditService,
    private readonly sso: SsoService,
    private readonly mfa: MfaService,
    private readonly notices: AccountNoticesService,
  ) {}

  private async createRow(
    client: Client,
    params: AuthorizeParams,
    state: { userId: string; sessionId: string; consented: boolean } | undefined,
    pending?: { userId: string; amr: readonly string[] },
  ): Promise<string> {
    const id = this.opaque.generate();
    const { hash } = this.opaque.hashForStorage("interaction", id);
    await this.prisma.oAuthInteraction.create({
      data: {
        tenantId: client.tenantId,
        clientId: client.id,
        idHash: hash,
        params: { ...params },
        ...(state === undefined ? {} : { status: "authenticated", ...state }),
        ...(pending === undefined
          ? {}
          : { pendingUserId: pending.userId, pendingAmr: [...pending.amr], pendingStepUp: true }),
        expiresAt: new Date(
          this.clock.nowDate().getTime() + this.config.oauth.interactionTtlSeconds * 1000,
        ),
      },
    });
    return id;
  }

  private loginUiUrl(path: string, id: string): string {
    const url = new URL(`${this.config.oauth.loginUiUrl}${path}`);
    url.searchParams.set("interaction_id", id);
    return url.toString();
  }

  /**
   * Crea la interacción y devuelve la URL de destino: login-ui (flujo normal) o, con una sesión
   * SSO válida, consentimiento o `resume`. Implementa `prompt` y `max_age` (OIDC Core §3.1.2.1).
   */
  async begin(client: Client, params: AuthorizeParams, cookieHeader?: string): Promise<string> {
    const none = params.prompt.includes("none");
    const reauth = (): never => {
      throw new AuthorizeRedirectError(params.redirectUri, params.state, "login_required");
    };
    const session = await this.sso.resolve(client.tenantId, cookieHeader);
    const age =
      session === null ? 0 : (this.clock.nowDate().getTime() - session.authTime.getTime()) / 1000;
    const usable =
      session !== null &&
      !params.prompt.includes("login") &&
      (params.maxAge === null || age <= params.maxAge);
    if (!usable) {
      if (none) return reauth();
      return this.loginUiUrl("/login", await this.createRow(client, params, undefined));
    }
    const user = await this.prisma.user.findFirst({
      where: { id: session.userId, tenantId: client.tenantId, status: "active", deletedAt: null },
    });
    if (user === null) {
      if (none) return reauth();
      return this.loginUiUrl("/login", await this.createRow(client, params, undefined));
    }
    // Un cliente con `mfa.mode: required` pide al menos `acr` 2 aunque la request no lo pida.
    const clientMfa = parseClientMfa(client.mfa);
    const needed = Math.max(
      requestedAcrLevel(params.acrValues),
      clientRequiresMfa(clientMfa) ? acrLevel(ACR_MFA) : 0,
    );
    if (acrLevel(acrFromAmr(session.amr)) < needed) {
      // La sesión SSO no alcanza el `acr` pedido: step-up (salvo que la política no pueda darlo).
      const tenant = await this.tenants.findActiveById(client.tenantId);
      if (
        tenant !== null &&
        (await this.mfa.requirementFor(user, tenant, needed, clientMfa)) !== "none"
      ) {
        if (none) return reauth();
        const stepUpId = await this.createRow(client, params, undefined, {
          userId: user.id,
          amr: session.amr,
        });
        return this.loginUiUrl("/stepup", stepUpId);
      }
    }
    const consented =
      !params.prompt.includes("consent") &&
      (!client.requireConsent || (await this.hasConsent(user.id, client, params)));
    if (!consented && none) {
      throw new AuthorizeRedirectError(params.redirectUri, params.state, "consent_required");
    }
    const created = await this.sessions.create({
      tenantId: client.tenantId,
      userId: user.id,
      clientId: client.id,
      amr: session.amr,
      ttlSeconds: client.refreshAbsoluteTtlSeconds,
      authTime: session.authTime,
    });
    const id = await this.createRow(client, params, {
      userId: user.id,
      sessionId: created.id,
      consented,
    });
    return consented ? this.resumeNext(id).resumeUrl : this.loginUiUrl("/consent", id);
  }

  /**
   * Interacción para autorizar un dispositivo (RFC 8628): el usuario ya ingresó el `user_code`. Pasa
   * por login (y MFA) como cualquier otra y SIEMPRE por consentimiento (`prompt=login consent`: no hay
   * SSO ni consentimiento previo que valga, porque quien confirma debe ver qué dispositivo autoriza).
   * Al completarse no emite un código: aprueba la autorización (`deviceId`).
   */
  beginDevice(
    client: Client,
    device: { readonly id: string; readonly scope: string; readonly audience: string | null },
  ): Promise<string> {
    return this.createRow(
      client,
      {
        redirectUri: `${this.config.oauth.loginUiUrl}/device`,
        scope: device.scope,
        state: null,
        nonce: null,
        codeChallenge: "device",
        audience: device.audience,
        dpopJkt: null,
        prompt: ["login", "consent"],
        maxAge: null,
        acrValues: [],
        deviceId: device.id,
      },
      undefined,
    );
  }

  /** Interacción viva por su id opaco; inexistente, vencida o completada es 404 (anti-enumeración). */
  async load(id: string): Promise<LoadedInteraction> {
    const hashes = this.opaque.candidates("interaction", id).map((c) => c.hash);
    const row = await this.prisma.oAuthInteraction.findFirst({ where: { idHash: { in: hashes } } });
    if (
      row === null ||
      row.status === "completed" ||
      row.expiresAt.getTime() <= this.clock.nowDate().getTime()
    ) {
      throw new NotFoundException();
    }
    const client = await this.prisma.client.findFirst({
      where: { id: row.clientId, deletedAt: null },
    });
    const tenant = await this.tenants.findActiveById(row.tenantId);
    if (client?.status !== "active" || tenant === null) throw new NotFoundException();
    return { rawId: id, row, client, tenant, params: readAuthorizeParams(row.params) };
  }

  async view(i: LoadedInteraction): Promise<InteractionView> {
    let step: InteractionView["step"] = i.row.status === "pending" ? "login" : "consent";
    if (step === "login" && i.row.pendingUserId !== null) {
      const pending = await this.pendingUser(i);
      step =
        pending === null || (await this.mfa.describe(pending, i.tenant)).mustEnroll
          ? "enroll"
          : "mfa";
    }
    const sources =
      step === "login"
        ? await this.prisma.identitySource.findMany({
            where: { tenantId: i.tenant.id, kind: "oidc_federation", enabled: true },
            orderBy: { priority: "asc" },
          })
        : [];
    return {
      step,
      stepUp: i.row.pendingStepUp,
      device: i.params.deviceId !== undefined && i.params.deviceId !== null,
      tenant: { slug: i.tenant.slug, name: i.tenant.name },
      client: { name: i.client.name },
      scopes: parseScopes(i.params.scope),
      federation: sources.map((src) => {
        const provider = providerOf(asConfig(src.config));
        return {
          id: src.publicId,
          name: src.name,
          ...(provider === undefined ? {} : { provider }),
        };
      }),
      passkeyLogin: step === "login" && parseAuthSettings(i.tenant.settings).passkeyLogin,
    };
  }

  async login(id: string, email: string, password: string, ip?: string): Promise<LoginResult> {
    const i = await this.load(id);
    if (i.row.status !== "pending") throw new NotFoundException();
    const outcome = await this.authn.login(i.tenant.id, email, password, {
      ip,
      minAcrLevel: requestedAcrLevel(i.params.acrValues),
      clientMfa: parseClientMfa(i.client.mfa),
    });
    if (!outcome.ok) {
      await this.audit.recordSafe({
        scope: `tenant:${i.tenant.publicId}`,
        tenantId: i.tenant.id,
        actor: "anonymous",
        action: "login",
        resource: `client:${i.client.clientId}`,
        outcome: "failure",
        reason: outcome.retryAfterSeconds === undefined ? "LOGIN_FAILED" : "IP_LOCKED",
      });
      if (outcome.retryAfterSeconds !== undefined) {
        throw new RateLimitedException(outcome.retryAfterSeconds);
      }
      throw new UnauthorizedException();
    }
    if (outcome.mfa !== "none") return this.beginSecondFactor(i, outcome.user, outcome.amr);
    return this.finishLogin(i, outcome.user, outcome.amr);
  }

  /**
   * Primer factor correcto (contraseña o federación), falta el segundo: la interacción queda a la
   * espera con el usuario pendiente; sin sesión ni cookie SSO todavía.
   */
  async beginSecondFactor(
    i: LoadedInteraction,
    user: User,
    amr: readonly string[],
  ): Promise<LoginResult> {
    await this.prisma.oAuthInteraction.update({
      where: { id: i.row.id },
      data: {
        pendingUserId: user.id,
        pendingAmr: [...amr],
        pendingStepUp: false,
        mfaAttempts: 0,
      },
    });
    return { next: { next: "mfa" } };
  }

  /** Usuario que ya pasó el primer factor en esta interacción (o `null`). */
  pendingUser(i: LoadedInteraction): Promise<User | null> {
    if (i.row.pendingUserId === null) return Promise.resolve(null);
    return this.prisma.user.findFirst({
      where: { id: i.row.pendingUserId, tenantId: i.tenant.id, status: "active", deletedAt: null },
    });
  }

  /**
   * Cierra el login de CUALQUIER fuente (contraseña, federación): crea la sesión del cliente y la
   * sesión de navegador (SSO) y decide consentimiento o `resume`.
   */
  async finishLogin(
    i: LoadedInteraction,
    user: User,
    amr: readonly string[],
  ): Promise<LoginResult> {
    const scope = `tenant:${i.tenant.publicId}`;
    const stepUp = i.row.pendingStepUp;
    const session = await this.sessions.create({
      tenantId: i.tenant.id,
      userId: user.id,
      clientId: i.client.id,
      amr,
      ttlSeconds: i.client.refreshAbsoluteTtlSeconds,
    });
    const consented =
      !i.params.prompt.includes("consent") &&
      (!i.client.requireConsent || (await this.hasConsent(user.id, i.client, i.params)));
    await this.prisma.oAuthInteraction.update({
      where: { id: i.row.id },
      data: {
        status: "authenticated",
        userId: user.id,
        sessionId: session.id,
        consented,
        pendingUserId: null,
        pendingAmr: [],
        pendingStepUp: false,
        mfaChallenge: null,
      },
    });
    const sso = await this.sso.create(i.tenant.id, user.id, amr);
    await this.audit.recordSafe({
      scope,
      tenantId: i.tenant.id,
      actor: `user:${user.publicId}`,
      action: "login",
      resource: `client:${i.client.clientId}`,
      outcome: "success",
    });
    await this.mfa.loginAlert(user, i.tenant, i.client.name);
    // Avisos tras una autenticación EXITOSA (no en un step-up: el usuario ya los vio al entrar).
    const notice = !stepUp && hasLoginNotice(await this.notices.forUser(user));
    const next: InteractionNext = notice
      ? { next: "notice" }
      : consented
        ? this.resumeNext(i.rawId)
        : { next: "consent" };
    return { next, ...(sso === undefined ? {} : { sso }) };
  }

  /**
   * Avisos del usuario recién autenticado en esta interacción y el paso al que seguir al elegir
   * "Más tarde". Solo existe con la interacción `authenticated` (login exitoso): antes, 404, para no
   * revelar el estado de ninguna cuenta a quien no se autenticó.
   */
  async noticesView(
    id: string,
  ): Promise<AccountNotices & { readonly continue: Exclude<InteractionNext, { next: "notice" }> }> {
    const i = await this.load(id);
    if (i.row.status !== "authenticated" || i.row.userId === null) throw new NotFoundException();
    const user = await this.prisma.user.findFirst({
      where: { id: i.row.userId, tenantId: i.tenant.id, status: "active", deletedAt: null },
    });
    if (user === null) throw new NotFoundException();
    return {
      ...(await this.notices.forUser(user)),
      continue: i.row.consented ? this.resumeNext(i.rawId) : { next: "consent" },
    };
  }

  private async hasConsent(
    userId: string,
    client: Client,
    params: AuthorizeParams,
  ): Promise<boolean> {
    const grant = await this.prisma.consentGrant.findFirst({
      where: { userId, clientId: client.id, revokedAt: null },
    });
    return grant !== null && isSubset(parseScopes(params.scope), grant.scopes);
  }

  async consent(id: string, approve: boolean): Promise<InteractionNext> {
    const i = await this.load(id);
    if (i.row.status !== "authenticated" || i.row.consented || i.row.userId === null) {
      throw new NotFoundException();
    }
    if (!approve) {
      if (i.row.sessionId !== null) await this.sessions.revoke(i.row.sessionId);
      if (i.params.deviceId !== undefined && i.params.deviceId !== null) {
        await this.prisma.deviceAuthorization.updateMany({
          where: { id: i.params.deviceId, status: "pending" },
          data: { status: "denied" },
        });
        const denier = await this.prisma.user.findFirst({ where: { id: i.row.userId } });
        await this.audit.recordSafe({
          scope: `tenant:${i.tenant.publicId}`,
          tenantId: i.tenant.id,
          actor: denier === null ? "anonymous" : `user:${denier.publicId}`,
          action: "device.deny",
          resource: `client:${i.client.clientId}`,
          outcome: "success",
        });
      }
      await this.prisma.oAuthInteraction.update({
        where: { id: i.row.id },
        data: { status: "completed" },
      });
      return {
        next: "redirect",
        redirectUrl: this.validator.redirectTo(i.params.redirectUri, i.params.state, {
          error: "access_denied",
        }),
      };
    }
    const requested = parseScopes(i.params.scope);
    const previous = await this.prisma.consentGrant.findFirst({
      where: { userId: i.row.userId, clientId: i.client.id },
    });
    const scopes = [...new Set([...(previous?.scopes ?? []), ...requested])];
    await this.prisma.consentGrant.upsert({
      where: { userId_clientId: { userId: i.row.userId, clientId: i.client.id } },
      create: { tenantId: i.tenant.id, userId: i.row.userId, clientId: i.client.id, scopes },
      update: { scopes, revokedAt: null, grantedAt: this.clock.nowDate() },
    });
    await this.prisma.oAuthInteraction.update({
      where: { id: i.row.id },
      data: { consented: true },
    });
    return this.resumeNext(id);
  }

  private resumeNext(id: string): { readonly next: "resume"; readonly resumeUrl: string } {
    const url = new URL(`${this.config.issuer}/oauth2/authorize/resume`);
    url.searchParams.set("interaction_id", id);
    return { next: "resume", resumeUrl: url.toString() };
  }

  /** Reclama la interacción (atómico) y entrega los datos para emitir el código. */
  async claim(id: string): Promise<LoadedInteraction & { sessionId: string }> {
    const i = await this.load(id);
    if (i.row.status !== "authenticated" || !i.row.consented || i.row.sessionId === null) {
      throw new OAuthError("invalid_request", { reason: "INTERACTION_NOT_READY" });
    }
    const claimed = await this.prisma.oAuthInteraction.updateMany({
      where: { id: i.row.id, status: "authenticated", consented: true },
      data: { status: "completed" },
    });
    if (claimed.count === 0) {
      throw new OAuthError("invalid_request", { reason: "INTERACTION_ALREADY_USED" });
    }
    return { ...i, sessionId: i.row.sessionId };
  }
}
