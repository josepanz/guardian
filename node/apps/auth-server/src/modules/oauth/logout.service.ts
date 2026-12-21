// Cierre de sesión. Patrón: servicio con dos entradas:
//  - RP-initiated logout (GET /oauth2/logout, OIDC RP-Initiated Logout 1.0): con `id_token_hint`
//    válido (firma propia, issuer y audiencia = client_id) revoca la sesión y redirige al
//    `post_logout_redirect_uri` SOLO si está registrado para el cliente. Sin hint no hay efectos:
//    se redirige a la pantalla de confirmación de login-ui (evita logout forzado por CSRF).
//  - Logout BFF (POST /oauth2/logout): sesión por cookie; exige CSRF y Origin, revoca y borra las
//    cookies.
import { Inject, Injectable } from "@nestjs/common";
import type { Client } from "@prisma/client";
import { verifyJwtWithJwks } from "@josepanz/guardian-core";
import { OAuthError } from "../../common/oauth/oauth-error";
import { redirectUriMatches } from "../../common/oauth/redirect-uri";
import { APP_CONFIG, type AppConfig } from "../../core/config";
import { PrismaService } from "../../core/prisma/prisma.service";
import { AuditService } from "../audit/audit.service";
import { CsrfService, type CsrfRequestContext } from "../session/csrf.service";
import { SessionCookiesService } from "../session/session-cookies.service";
import { SessionService } from "../session/session.service";
import { SsoService } from "../session/sso.service";
import { SigningKeysService } from "../signing-keys/signing-keys.service";
import type { OAuthParams } from "./params";

@Injectable()
export class LogoutService {
  constructor(
    @Inject(APP_CONFIG) private readonly config: AppConfig,
    private readonly prisma: PrismaService,
    private readonly signing: SigningKeysService,
    private readonly sessions: SessionService,
    private readonly csrf: CsrfService,
    private readonly cookies: SessionCookiesService,
    private readonly audit: AuditService,
    private readonly sso: SsoService,
  ) {}

  private loggedOutUrl(): string {
    return `${this.config.oauth.loginUiUrl}/logout`;
  }

  /** Devuelve a dónde redirigir al navegador. */
  async rpInitiated(params: OAuthParams): Promise<string> {
    const hint = params.get("id_token_hint");
    if (hint === undefined) return this.loggedOutUrl();
    const { keys } = await this.signing.getJwks();
    let sid: string | undefined;
    let client: Client | null = null;
    try {
      const { payload } = verifyJwtWithJwks(hint, keys, {
        algorithms: ["ES256", "RS256", "EdDSA"],
        typ: "JWT",
      });
      const aud = typeof payload.aud === "string" ? payload.aud : undefined;
      if (payload.iss !== this.config.issuer || aud === undefined) return this.loggedOutUrl();
      const hinted = params.get("client_id");
      if (hinted !== undefined && hinted !== aud) return this.loggedOutUrl();
      client = await this.prisma.client.findFirst({ where: { clientId: aud, deletedAt: null } });
      sid = typeof payload.sid === "string" ? payload.sid : undefined;
    } catch {
      return this.loggedOutUrl();
    }
    if (client === null || sid === undefined) return this.loggedOutUrl();
    const session = await this.sessions.findActive(sid, client.tenantId);
    if (session !== null) {
      await this.sessions.revoke(session.id, "logout");
      await this.sso.revokeAllForUser(session.userId);
    }
    const target = params.get("post_logout_redirect_uri");
    if (
      target === undefined ||
      !redirectUriMatches(client.applicationType, client.postLogoutRedirectUris, target)
    ) {
      return this.loggedOutUrl();
    }
    const url = new URL(target);
    const state = params.get("state");
    if (state !== undefined) url.searchParams.set("state", state);
    return url.toString();
  }

  /** Logout BFF: cookie de acceso + CSRF + Origin. Borra las cookies. */
  async bff(
    cookieHeader: string | undefined,
    csrf: CsrfRequestContext,
    clear: () => void,
  ): Promise<void> {
    const access = this.cookies.read(cookieHeader).access;
    if (access === undefined)
      throw new OAuthError("invalid_token", { reason: "NO_SESSION_COOKIE" });
    // Un token vencido igual identifica la sesión a cerrar: se acepta si la firma es válida.
    const { keys } = await this.signing.getJwks();
    let payload: Readonly<Record<string, unknown>>;
    try {
      payload = verifyJwtWithJwks(access, keys, {
        algorithms: ["ES256", "RS256", "EdDSA"],
        typ: "at+jwt",
      }).payload;
    } catch {
      throw new OAuthError("invalid_token", { reason: "BAD_SESSION_COOKIE" });
    }
    const sid = typeof payload.sid === "string" ? payload.sid : undefined;
    const clientId = typeof payload.client_id === "string" ? payload.client_id : undefined;
    if (sid === undefined || payload.iss !== this.config.issuer || clientId === undefined) {
      throw new OAuthError("invalid_token", { reason: "BAD_SESSION_CLAIMS" });
    }
    const client = await this.prisma.client.findFirst({ where: { clientId, deletedAt: null } });
    this.csrf.assertRequest(csrf, sid, [
      ...(client?.allowedOrigins ?? []),
      ...this.csrf.interactionOrigins(),
    ]);
    const session = client === null ? null : await this.sessions.findActive(sid, client.tenantId);
    if (session !== null) {
      await this.sessions.revoke(session.id, "logout");
      await this.sso.revokeAllForUser(session.userId);
      await this.audit.recordSafe({
        scope: `scope:global`,
        tenantId: session.tenantId,
        actor: `session:${session.publicId}`,
        action: "logout",
        outcome: "success",
      });
    }
    clear();
  }
}
