// Interacción de login y consentimiento de `/oauth2/authorize`. Patrón: máquina de estados
// persistida (`pending` -> `authenticated` -> `completed`) con `interaction_id` opaco (solo su
// HMAC en la base). La UI hospedada (login-ui) NUNCA ve códigos ni secretos: después del login
// y del consentimiento navega a `/oauth2/authorize/resume`, donde el servidor emite el código y
// redirige al cliente. El paso final es atómico (`updateMany where status = authenticated`).
import { Inject, Injectable, NotFoundException, UnauthorizedException } from "@nestjs/common";
import type { Client, OAuthInteraction, Tenant } from "@prisma/client";
import { OAuthError } from "../../common/oauth/oauth-error";
import { APP_CONFIG, type AppConfig } from "../../core/config";
import { ClockService } from "../../core/crypto/clock.service";
import { PrismaService } from "../../core/prisma/prisma.service";
import { AuditService } from "../audit/audit.service";
import { AuthenticationService } from "../identity/authentication.service";
import { OpaqueTokenService } from "../oauth/opaque-token.service";
import { isSubset, parseScopes } from "../oauth/params";
import { SessionService } from "../session/session.service";
import { TenantService } from "../tenants/tenant.service";
import {
  AuthorizeRequestService,
  readAuthorizeParams,
  type AuthorizeParams,
} from "./authorize-request.service";

export interface LoadedInteraction {
  readonly row: OAuthInteraction;
  readonly client: Client;
  readonly tenant: Tenant;
  readonly params: AuthorizeParams;
}

export interface InteractionView {
  readonly step: "login" | "consent";
  readonly tenant: { readonly slug: string; readonly name: string };
  readonly client: { readonly name: string };
  readonly scopes: readonly string[];
}

export type InteractionNext =
  | { readonly next: "consent" }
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
  ) {}

  /** Crea la interacción y devuelve la URL de login-ui con el `interaction_id` opaco. */
  async begin(client: Client, params: AuthorizeParams): Promise<string> {
    const id = this.opaque.generate();
    const { hash } = this.opaque.hashForStorage("interaction", id);
    await this.prisma.oAuthInteraction.create({
      data: {
        tenantId: client.tenantId,
        clientId: client.id,
        idHash: hash,
        params: { ...params },
        expiresAt: new Date(
          this.clock.nowDate().getTime() + this.config.oauth.interactionTtlSeconds * 1000,
        ),
      },
    });
    const url = new URL(`${this.config.oauth.loginUiUrl}/login`);
    url.searchParams.set("interaction_id", id);
    return url.toString();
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
    return { row, client, tenant, params: readAuthorizeParams(row.params) };
  }

  view(i: LoadedInteraction): InteractionView {
    const step = i.row.status === "pending" ? "login" : "consent";
    return {
      step,
      tenant: { slug: i.tenant.slug, name: i.tenant.name },
      client: { name: i.client.name },
      scopes: parseScopes(i.params.scope),
    };
  }

  async login(id: string, email: string, password: string): Promise<InteractionNext> {
    const i = await this.load(id);
    if (i.row.status !== "pending") throw new NotFoundException();
    const outcome = await this.authn.login(i.tenant.id, email, password);
    const scope = `tenant:${i.tenant.publicId}`;
    if (!outcome.ok) {
      await this.audit.recordSafe({
        scope,
        tenantId: i.tenant.id,
        actor: "anonymous",
        action: "login",
        resource: `client:${i.client.clientId}`,
        outcome: "failure",
        reason: "LOGIN_FAILED",
      });
      throw new UnauthorizedException();
    }
    const session = await this.sessions.create({
      tenantId: i.tenant.id,
      userId: outcome.user.id,
      clientId: i.client.id,
      amr: outcome.amr,
      ttlSeconds: i.client.refreshAbsoluteTtlSeconds,
    });
    const consented = !i.client.requireConsent || (await this.hasConsent(outcome.user.id, i));
    await this.prisma.oAuthInteraction.update({
      where: { id: i.row.id },
      data: { status: "authenticated", userId: outcome.user.id, sessionId: session.id, consented },
    });
    await this.audit.recordSafe({
      scope,
      tenantId: i.tenant.id,
      actor: `user:${outcome.user.publicId}`,
      action: "login",
      resource: `client:${i.client.clientId}`,
      outcome: "success",
    });
    return consented ? this.resumeNext(id) : { next: "consent" };
  }

  private async hasConsent(userId: string, i: LoadedInteraction): Promise<boolean> {
    const grant = await this.prisma.consentGrant.findFirst({
      where: { userId, clientId: i.client.id, revokedAt: null },
    });
    return grant !== null && isSubset(parseScopes(i.params.scope), grant.scopes);
  }

  async consent(id: string, approve: boolean): Promise<InteractionNext> {
    const i = await this.load(id);
    if (i.row.status !== "authenticated" || i.row.consented || i.row.userId === null) {
      throw new NotFoundException();
    }
    if (!approve) {
      if (i.row.sessionId !== null) await this.sessions.revoke(i.row.sessionId);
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

  private resumeNext(id: string): InteractionNext {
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
