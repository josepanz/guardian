// Endpoints para validadores remotos (autenticados como API Client con `credentials:read`):
//   GET /v1/credentials/status?kid=|clientId=      estado vigente de una credencial o cliente
//   GET /v1/credentials/revocations?since=<seq>    feed de polling (respaldo del push)
//   GET /v1/credentials/revocations/stream         push SSE de cada revocación (Last-Event-ID / ?since)
// Todo acotado al tenant del validador: lo ajeno es 404 (anti-BOLA) y el feed solo trae eventos de
// su tenant. El stream se corta solo cuando el propio validador deja de ser válido, y se renueva
// cada 15 min (el validador reconecta con `Last-Event-ID` y se vuelve a autenticar). Sin secretos.
import {
  BadRequestException,
  Controller,
  Get,
  Inject,
  NotFoundException,
  Query,
  Req,
  Res,
} from "@nestjs/common";
import type { Request, Response } from "express";
import { CurrentClient, type ClientPrincipal } from "../common/auth/client-principal";
import { ClientAuth, RequireScopes } from "../common/decorators/client-auth.decorator";
import { APP_CONFIG, type AppConfig } from "../core/config";
import { ClockService } from "../core/crypto/clock.service";
import { PrismaService } from "../core/prisma/prisma.service";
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

@Controller("v1/credentials")
@ClientAuth()
export class CredentialsController {
  constructor(
    @Inject(APP_CONFIG) private readonly config: AppConfig,
    private readonly prisma: PrismaService,
    private readonly clock: ClockService,
    private readonly events: CredentialEventsService,
  ) {}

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
