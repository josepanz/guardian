// Endpoints para validadores remotos (autenticados como API Client con `credentials:read`):
//   GET /v1/credentials/status?kid=|clientId=      estado vigente de una credencial o cliente
//   GET /v1/credentials/revocations?since=<seq>    feed de polling (respaldo del push)
//   GET /v1/credentials/revocations/stream         push SSE de cada revocación (Last-Event-ID / ?since)
//   POST /v1/credentials/verify                    verificación delegada (scope `credentials:verify`,
//                                                  spec/CREDENTIAL-VERIFY.md): API key, Basic o GRS-1
// Todo acotado al tenant del validador: lo ajeno es 404 (anti-BOLA) y el feed solo trae eventos de
// su tenant. El stream se corta solo cuando el propio validador deja de ser válido, y se renueva
// cada 15 min (el validador reconecta con `Last-Event-ID` y se vuelve a autenticar). Sin secretos.
import {
  BadRequestException,
  Body,
  Controller,
  ForbiddenException,
  Get,
  HttpCode,
  Inject,
  NotFoundException,
  Post,
  Query,
  Req,
  Res,
  UnauthorizedException,
} from "@nestjs/common";
import {
  GuardianError,
  checkVerifyRequest,
  verifyCacheTtl,
  type VerifyCredentialRequest,
  type VerifyCredentialResult,
} from "@josepanz/guardian-core";
import type { Request, Response } from "express";
import { CurrentClient, type ClientPrincipal } from "../common/auth/client-principal";
import { ClientAuth, RequireScopes } from "../common/decorators/client-auth.decorator";
import { APP_CONFIG, type AppConfig } from "../core/config";
import { RateLimitedException } from "../common/http/problem.exceptions";
import { ClockService } from "../core/crypto/clock.service";
import { PrismaService } from "../core/prisma/prisma.service";
import { AuditService } from "../modules/audit/audit.service";
import {
  ClientAuthenticator,
  type PresentedCredential,
} from "../modules/api-clients/client-authenticator.service";
import { ClientRateLimiter } from "../modules/api-clients/client-rate-limiter.service";
import {
  CredentialEventsService,
  MAX_FEED_PAGE,
  type CredentialEventView,
} from "../modules/api-clients/credential-events.service";
import { CredentialFeedQuery, CredentialStatusQuery } from "./credentials-dto";

const STREAM_MAX_SECONDS = 900;
const TERMINAL = new Set(["client.suspended", "client.revoked", "client.deleted"]);

export interface CredentialStatusView {
  readonly clientId: string;
  readonly kid?: string;
  readonly status: "active" | "suspended" | "revoked" | "expired";
  readonly generation?: number;
  /** Para validadores remotos de GAK-1 (recalculan el secreto con un subárbol GKD-1 delegado). */
  readonly env?: string;
  readonly masterKeyVersion?: number;
  /** `Tenant.publicId` del cliente. */
  readonly tenant?: string;
  /** Scopes efectivos del cliente (`dominio:acción`). */
  readonly scopes?: readonly string[];
  readonly graceUntil: string | null;
  readonly expiresAt: string | null;
}

function toPresented(r: VerifyCredentialRequest): PresentedCredential {
  switch (r.type) {
    case "basic":
      return { mode: "basic", token: r.credential };
    case "api_key":
      return { mode: "api_key", key: r.credential };
    case "grs1":
      return {
        mode: "signed",
        kid: r.kid,
        scheme: r.scheme,
        canonical: r.canonical,
        signature: r.signature,
      };
  }
}

@Controller("v1/credentials")
@ClientAuth()
export class CredentialsController {
  constructor(
    @Inject(APP_CONFIG) private readonly config: AppConfig,
    private readonly prisma: PrismaService,
    private readonly clock: ClockService,
    private readonly events: CredentialEventsService,
    private readonly authenticator: ClientAuthenticator,
    private readonly limiter: ClientRateLimiter,
    private readonly audit: AuditService,
  ) {}

  /**
   * Verificación remota (CREDENTIAL-VERIFY): la MISMA cadena que autentica a un API Client
   * (`ClientAuthenticator.verifyPresented`). Todo rechazo de la credencial es `{ active: false }`
   * (anti-enumeración); 400 solo para un pedido mal formado; 429 con `Retry-After` por el rate limit
   * del cliente verificado o por agotar el presupuesto de rechazos del resource server.
   */
  @Post("verify")
  @HttpCode(200)
  @RequireScopes("credentials:verify")
  async verify(
    @CurrentClient() caller: ClientPrincipal,
    @Body() body: unknown,
    @Res({ passthrough: true }) res: Response,
  ): Promise<VerifyCredentialResult | { active: false }> {
    res.set("Cache-Control", "no-store");
    let request: VerifyCredentialRequest;
    try {
      request = checkVerifyRequest(body);
    } catch (e) {
      if (!(e instanceof GuardianError)) throw e;
      await this.audit.recordSafe({
        scope: "scope:global",
        actor: `client:${caller.clientId}`,
        action: "credentials.verify",
        resource: "request",
        outcome: "failure",
        reason: e.code,
      });
      throw new BadRequestException();
    }
    try {
      const { principal, exp } = await this.authenticator.verifyPresented(toPresented(request), {
        ip: request.clientIp,
        callerTenantId: caller.tenantId,
      });
      return {
        active: true,
        type: request.type,
        client_id: principal.clientId,
        sub: principal.clientId,
        tenant: principal.tenantPublicId,
        scopes: principal.scopes,
        status: "active",
        ...(principal.kid === undefined ? {} : { kid: principal.kid }),
        ...(principal.profile === undefined ? {} : { profile: principal.profile }),
        exp,
        cache_ttl: verifyCacheTtl({
          type: request.type,
          now: this.clock.nowSeconds(),
          configuredTtl: this.config.clientApi.cacheSeconds,
          exp,
        }),
      };
    } catch (e) {
      // 401/403 de la cadena = credencial rechazada; 429 y 503 (store de nonces) se propagan.
      if (!(e instanceof UnauthorizedException || e instanceof ForbiddenException)) throw e;
      if (e instanceof ForbiddenException) {
        await this.audit.recordSafe({
          scope: "scope:global",
          actor: "client:unauthenticated",
          action: "client.auth",
          resource: `mode:${toPresented(request).mode}`,
          outcome: "failure",
          reason: "POLICY_DENIED",
        });
      }
      await this.chargeRejection(caller);
      return { active: false };
    }
  }

  /**
   * Presupuesto de rechazos por resource server y minuto (la mitad de su límite, mínimo 1, más el
   * burst): superado, el rechazo es 429. Las verificaciones válidas no se ven afectadas.
   */
  private async chargeRejection(caller: ClientPrincipal): Promise<void> {
    const rs = await this.prisma.apiClient.findFirst({ where: { id: caller.apiClientId } });
    if (rs === null) return;
    const decision = await this.limiter.check({
      id: `verify-rejections:${rs.id}`,
      rateLimitPerMinute: Math.max(1, Math.floor(rs.rateLimitPerMinute / 2)),
      burst: rs.burst,
    });
    if (!decision.allowed) throw new RateLimitedException(decision.retryAfterSeconds);
  }

  @Get("status")
  @RequireScopes("credentials:read")
  async status(
    @CurrentClient() caller: ClientPrincipal,
    @Query() q: CredentialStatusQuery,
  ): Promise<CredentialStatusView> {
    if ((q.kid === undefined) === (q.clientId === undefined)) throw new BadRequestException();
    const credential =
      q.kid === undefined
        ? null
        : await this.prisma.apiCredential.findFirst({ where: { kid: q.kid } });
    const client =
      credential === null && q.kid !== undefined
        ? null
        : await this.prisma.apiClient.findFirst({
            where: {
              tenantId: caller.tenantId,
              ...(credential === null
                ? { clientId: q.clientId ?? "" }
                : { id: credential.apiClientId }),
            },
          });
    if (client === null) throw new NotFoundException(); // inexistente o de otro tenant
    const now = this.clock.nowDate().getTime();
    const expired = [client.expiresAt, credential?.expiresAt ?? null].some(
      (d) => d !== null && d.getTime() <= now,
    );
    const status =
      client.deletedAt !== null || client.status === "revoked" || credential?.status === "revoked"
        ? "revoked"
        : client.status === "suspended" || credential?.status === "suspended"
          ? "suspended"
          : expired
            ? "expired"
            : "active";
    return {
      clientId: client.clientId,
      ...(credential?.kid === undefined || credential.kid === null ? {} : { kid: credential.kid }),
      status,
      ...(credential === null ? {} : { generation: credential.generation }),
      ...(credential?.env === undefined || credential.env === null ? {} : { env: credential.env }),
      ...(credential?.masterKeyVersion === undefined || credential.masterKeyVersion === null
        ? {}
        : { masterKeyVersion: credential.masterKeyVersion }),
      tenant: caller.tenantPublicId,
      scopes: client.scopes,
      graceUntil: credential?.graceUntil?.toISOString() ?? null,
      expiresAt: (credential?.expiresAt ?? client.expiresAt)?.toISOString() ?? null,
    };
  }

  @Get("revocations")
  @RequireScopes("credentials:read")
  async feed(
    @CurrentClient() caller: ClientPrincipal,
    @Query() q: CredentialFeedQuery,
  ): Promise<{ events: CredentialEventView[]; nextSince: number }> {
    const since = q.since ?? 0;
    const events = await this.events.since(caller.tenantId, since, q.limit ?? MAX_FEED_PAGE);
    return { events, nextSince: events.at(-1)?.seq ?? since };
  }

  @Get("revocations/stream")
  @RequireScopes("credentials:read")
  async stream(
    @CurrentClient() caller: ClientPrincipal,
    @Query() q: CredentialFeedQuery,
    @Req() req: Request,
    @Res() res: Response,
  ): Promise<void> {
    const header = req.headers["last-event-id"];
    const resumed = typeof header === "string" && header !== "" ? Number(header) : Number.NaN;
    // Reanudación explícita (Last-Event-ID o ?since); sin ella el stream empieza "desde ahora".
    const resumeFrom = Number.isSafeInteger(resumed) && resumed >= 0 ? resumed : q.since;
    let sent = 0;
    res.status(200).set({
      "Content-Type": "text/event-stream; charset=utf-8",
      "Cache-Control": "no-store",
      Connection: "keep-alive",
      "X-Accel-Buffering": "no",
    });
    res.flushHeaders();
    res.write("retry: 2000\n\n");

    let closed = false;
    let replaying = true;
    const buffered: CredentialEventView[] = [];
    const finish = (): void => {
      if (closed) return;
      closed = true;
      clearInterval(heartbeat);
      clearTimeout(lifetime);
      unsubscribe();
      if (!res.writableEnded) res.end();
    };
    const send = (e: CredentialEventView): void => {
      if (closed || e.seq <= sent) return;
      sent = e.seq;
      res.write(`id: ${String(e.seq)}\nevent: revocation\ndata: ${JSON.stringify(e)}\n\n`);
      const ownEnd = TERMINAL.has(e.type) && e.clientId === caller.clientId;
      const ownKey = e.type === "credential.revoked" && e.kid !== null && e.kid === caller.kid;
      if (ownEnd || ownKey) finish(); // el validador ya no es válido: se corta el stream
    };
    const unsubscribe = this.events.subscribe((e) => {
      if (e.tenantId !== caller.tenantId) return;
      if (replaying) buffered.push(e);
      else send(e);
    });
    const heartbeat = setInterval(() => {
      if (!closed) res.write(": ping\n\n");
    }, this.config.clientApi.sseHeartbeatSeconds * 1000);
    heartbeat.unref();
    const lifetime = setTimeout(() => {
      if (!closed) res.write("event: reconnect\ndata: {}\n\n");
      finish();
    }, STREAM_MAX_SECONDS * 1000);
    lifetime.unref();
    req.on("close", finish);
    res.on("close", finish);

    // Primero lo que se perdió (reanudación), después lo que llegó mientras tanto, sin duplicar.
    sent = resumeFrom ?? (await this.events.latestSeq(caller.tenantId));
    for (;;) {
      const batch = await this.events.since(caller.tenantId, sent, MAX_FEED_PAGE);
      for (const e of batch) send(e);
      if (batch.length < MAX_FEED_PAGE) break;
    }
    replaying = false;
    for (const e of buffered.splice(0)) send(e);
  }
}
