// Device authorization grant (RFC 8628): lado servidor de la autorización de un dispositivo sin
// navegador. Patrón: máquina de estados persistida (`pending` -> `approved`|`denied` -> `consumed`).
//  - `start`: el dispositivo pide `device_code` (secreto, para el polling) y `user_code` (corto, para
//    la persona); ambos se guardan solo como HMAC con clave (`OpaqueTokenService`);
//  - `verify`: la persona ingresa el `user_code` en login-ui. Antes de consultar se aplica el límite de
//    intentos por IP (bloqueo progresivo; los fallos acumulan) y el código se CONSUME al ingresarlo:
//    un segundo ingreso del mismo código no funciona. Se abre una interacción normal de login (con MFA)
//    y consentimiento obligatorio;
//  - `approve`: la interacción terminó; la autorización queda `approved` con la sesión del usuario.
// El canje (polling) lo hace `DeviceCodeGrant`.
import { Inject, Injectable, NotFoundException } from "@nestjs/common";
import type { Client, Tenant } from "@prisma/client";
import { RateLimitedException } from "../../common/http/problem.exceptions";
import { OAuthError } from "../../common/oauth/oauth-error";
import { APP_CONFIG, type AppConfig } from "../../core/config";
import { ClockService } from "../../core/crypto/clock.service";
import { PrismaService } from "../../core/prisma/prisma.service";
import { AuditService, GLOBAL_AUDIT_SCOPE } from "../audit/audit.service";
import { GRANT } from "../grants/grant";
import { InteractionService } from "../interaction/interaction.service";
import { OpaqueTokenService } from "../oauth/opaque-token.service";
import type { OAuthParams } from "../oauth/params";
import { resolveAudience, resolveScope } from "../oauth/resolve";
import { TenantService } from "../tenants/tenant.service";
import { LoginIpGuard } from "../users/login-ip-guard.service";
import { formatUserCode, generateUserCode, normalizeUserCode } from "./user-code";

export interface DeviceAuthorizationResponse {
  readonly device_code: string;
  readonly user_code: string;
  readonly verification_uri: string;
  readonly verification_uri_complete: string;
  readonly expires_in: number;
  readonly interval: number;
}

export interface DeviceVerifyResult {
  readonly interactionId: string;
}

/** Resultado interno de `verify`: el público más la cookie de binding de la interacción creada. */
export interface DeviceVerifyOutcome extends DeviceVerifyResult {
  readonly setCookie?: string;
}

const MAX_CODE_COLLISIONS = 5;

@Injectable()
export class DeviceAuthorizationService {
  constructor(
    @Inject(APP_CONFIG) private readonly config: AppConfig,
    private readonly prisma: PrismaService,
    private readonly clock: ClockService,
    private readonly opaque: OpaqueTokenService,
    private readonly audit: AuditService,
    private readonly interactions: InteractionService,
    private readonly tenants: TenantService,
    private readonly ipGuard: LoginIpGuard,
  ) {}

  private verificationUri(): string {
    return `${this.config.oauth.loginUiUrl}/device`;
  }

  /** `POST /oauth2/device_authorization`: el cliente (ya autenticado) pide un par de códigos. */
  async start(
    client: Client,
    tenant: Tenant,
    params: OAuthParams,
  ): Promise<DeviceAuthorizationResponse> {
    const scope = resolveScope(params.get("scope"), client.scopes);
    const audience = resolveAudience(client, params);
    const now = this.clock.nowDate();
    const ttl = this.config.oauth.deviceCodeTtlSeconds;
    const deviceCode = this.opaque.generate();
    const device = this.opaque.hashForStorage("device-code", deviceCode);
    for (let attempt = 0; attempt < MAX_CODE_COLLISIONS; attempt++) {
      const userCode = generateUserCode();
      const user = this.opaque.hashForStorage("user-code", userCode);
      try {
        await this.prisma.deviceAuthorization.create({
          data: {
            tenantId: tenant.id,
            clientId: client.id,
            deviceCodeHash: device.hash,
            userCodeHash: user.hash,
            masterKeyVersion: device.version,
            scope,
            audience:
              params.has("resource") || params.has("audience") ? (audience[0] ?? null) : null,
            intervalSeconds: this.config.oauth.devicePollIntervalSeconds,
            expiresAt: new Date(now.getTime() + ttl * 1000),
          },
        });
      } catch (e) {
        if (typeof e === "object" && e !== null && "code" in e && e.code === "P2002") continue;
        throw e;
      }
      await this.audit.recordSafe({
        scope: `tenant:${tenant.publicId}`,
        tenantId: tenant.id,
        actor: `client:${client.clientId}`,
        action: "device.start",
        resource: `client:${client.clientId}`,
        outcome: "success",
      });
      const display = formatUserCode(userCode);
      const complete = new URL(this.verificationUri());
      complete.searchParams.set("user_code", display);
      return {
        device_code: deviceCode,
        user_code: display,
        verification_uri: this.verificationUri(),
        verification_uri_complete: complete.toString(),
        expires_in: ttl,
        interval: this.config.oauth.devicePollIntervalSeconds,
      };
    }
    throw new OAuthError("server_error", { reason: "USER_CODE_COLLISIONS" });
  }

  /**
   * La persona ingresó el `user_code`. Inexistente, vencido, ya ingresado o con el cliente o el tenant
   * inactivos es el mismo 404 (anti-enumeración); cada fallo suma al bloqueo por IP.
   */
  async verify(rawUserCode: string, ip: string | undefined): Promise<DeviceVerifyOutcome> {
    const ipKey = ip === undefined ? undefined : `device:${ip}`;
    const wait = await this.ipGuard.retryAfterSeconds(ipKey);
    if (wait > 0) throw new RateLimitedException(wait);
    const found = await this.claimable(rawUserCode);
    if (found === null) {
      await this.ipGuard.registerFailure(ipKey);
      if ((await this.ipGuard.retryAfterSeconds(ipKey)) > 0) {
        await this.audit.recordSafe({
          scope: GLOBAL_AUDIT_SCOPE,
          actor: "anonymous",
          action: "device.lock",
          resource: "device:user-code",
          outcome: "denied",
          reason: "USER_CODE_ATTEMPTS",
        });
      }
      throw new NotFoundException();
    }
    const { row, client } = found;
    // El código se consume al ingresarlo: sin esto, quien lo adivine antes que la persona lo reusa.
    const claimed = await this.prisma.deviceAuthorization.updateMany({
      where: { id: row.id, status: "pending", claimedAt: null },
      data: { claimedAt: this.clock.nowDate() },
    });
    if (claimed.count === 0) {
      await this.ipGuard.registerFailure(ipKey);
      throw new NotFoundException();
    }
    const created = await this.interactions.beginDevice(client, row);
    return {
      interactionId: created.id,
      ...(created.setCookie === undefined ? {} : { setCookie: created.setCookie }),
    };
  }

  private async claimable(rawUserCode: string) {
    const code = normalizeUserCode(rawUserCode);
    if (code === undefined) return null;
    const hashes = this.opaque.candidates("user-code", code).map((c) => c.hash);
    const row = await this.prisma.deviceAuthorization.findFirst({
      where: { userCodeHash: { in: hashes }, status: "pending", claimedAt: null },
    });
    if (row === null || row.expiresAt.getTime() <= this.clock.nowDate().getTime()) return null;
    const client = await this.prisma.client.findFirst({
      where: { id: row.clientId, deletedAt: null },
    });
    if (client?.status !== "active" || !client.grantTypes.includes(GRANT.deviceCode)) return null;
    if ((await this.tenants.findActiveById(row.tenantId)) === null) return null;
    return { row, client };
  }

  /** La interacción terminó con consentimiento: la autorización pasa a `approved` con la sesión. */
  async approve(
    deviceId: string,
    sessionId: string,
    client: Client,
    tenant: Tenant,
  ): Promise<void> {
    const approved = await this.prisma.deviceAuthorization.updateMany({
      where: {
        id: deviceId,
        status: "pending",
        claimedAt: { not: null },
        expiresAt: { gt: this.clock.nowDate() },
      },
      data: { status: "approved", sessionId },
    });
    if (approved.count === 0) return; // vencida o ya resuelta: el dispositivo lo verá al consultar
    const session = await this.prisma.session.findFirst({ where: { id: sessionId } });
    const user =
      session === null ? null : await this.prisma.user.findFirst({ where: { id: session.userId } });
    await this.audit.recordSafe({
      scope: `tenant:${tenant.publicId}`,
      tenantId: tenant.id,
      actor: user === null ? "anonymous" : `user:${user.publicId}`,
      action: "device.approve",
      resource: `client:${client.clientId}`,
      outcome: "success",
    });
  }
}
