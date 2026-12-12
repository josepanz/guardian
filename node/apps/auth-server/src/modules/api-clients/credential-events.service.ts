// Feed de revocaciones de credenciales. Patrón: observer con persistencia — cada cambio que debe
// llegar a los validadores (revocación, suspensión, rotación, edición) se guarda como evento
// append-only (`credential_event`, posición monótona `seq`) y se difunde en vivo: a los
// suscriptores del proceso (SSE, caché de verificación) y, con Redis, a las demás réplicas por
// pub/sub. El polling (`?since=<seq>`) lee la tabla, así que un validador que se perdió el push
// se pone al día. Los eventos no llevan secretos: solo `client_id`, `kid` y un motivo estable.
import { randomUUID } from "node:crypto";
import {
  Inject,
  Injectable,
  Logger,
  type OnModuleDestroy,
  type OnModuleInit,
} from "@nestjs/common";
import { APP_CONFIG, type AppConfig } from "../../core/config";
import { PrismaService } from "../../core/prisma/prisma.service";
import { RedisService } from "../../core/redis/redis.service";

export type CredentialEventType =
  | "credential.revoked"
  | "credential.rotated"
  | "secret.rotated"
  | "client.suspended"
  | "client.revoked"
  | "client.deleted"
  | "client.updated";

export interface CredentialEventView {
  readonly seq: number;
  readonly type: CredentialEventType;
  readonly tenantId: string;
  readonly clientId: string;
  readonly kid: string | null;
  readonly reason: string;
  /** ISO 8601. */
  readonly at: string;
}

export interface PublishInput {
  readonly tenantId: string;
  readonly type: CredentialEventType;
  readonly clientId: string;
  readonly kid?: string | undefined;
  readonly reason?: string | undefined;
}

export type CredentialEventListener = (event: CredentialEventView) => void;

const CHANNEL = "gdn:credential-events";
export const MAX_FEED_PAGE = 500;

interface Row {
  readonly seq: bigint | number;
  readonly type: string;
  readonly tenantId: string;
  readonly clientId: string;
  readonly kid: string | null;
  readonly reason: string;
  readonly createdAt: Date;
}

const toView = (r: Row): CredentialEventView => ({
  seq: Number(r.seq),
  type: r.type as CredentialEventType,
  tenantId: r.tenantId,
  clientId: r.clientId,
  kid: r.kid,
  reason: r.reason,
  at: r.createdAt.toISOString(),
});

function parseView(text: string): { origin: string; event: CredentialEventView } | undefined {
  try {
    const v: unknown = JSON.parse(text);
    if (typeof v !== "object" || v === null) return undefined;
    const { origin, event } = v as { origin?: unknown; event?: unknown };
    if (typeof origin !== "string" || typeof event !== "object" || event === null) {
      return undefined;
    }
    return { origin, event: event as CredentialEventView };
  } catch {
    return undefined;
  }
}

@Injectable()
export class CredentialEventsService implements OnModuleInit, OnModuleDestroy {
  private readonly logger = new Logger(CredentialEventsService.name);
  private readonly listeners = new Set<CredentialEventListener>();
  private readonly instanceId = randomUUID();
  private subscriber: { disconnect(): void } | undefined;

  constructor(
    @Inject(APP_CONFIG) private readonly config: AppConfig,
    private readonly prisma: PrismaService,
    private readonly redis: RedisService,
  ) {}

  /** Con Redis, escucha los eventos de las demás réplicas (el push cruza pods). */
  async onModuleInit(): Promise<void> {
    const client = this.redis.client;
    if (client === undefined) return;
    try {
      const sub = client.duplicate({ enableOfflineQueue: true });
      this.subscriber = sub;
      sub.on("message", (_channel: string, text: string) => {
        const parsed = parseView(text);
        if (parsed !== undefined && parsed.origin !== this.instanceId) this.emit(parsed.event);
      });
      sub.on("error", () => {
        this.logger.error("Error del suscriptor Redis del feed de revocaciones");
      });
      await sub.subscribe(CHANNEL);
    } catch {
      this.logger.error("No se pudo suscribir al feed de revocaciones por Redis; solo push local");
    }
  }

  onModuleDestroy(): void {
    this.subscriber?.disconnect();
    this.listeners.clear();
  }

  /** Alta del evento y difusión. Devuelve el evento persistido (con su `seq`). */
  async publish(input: PublishInput): Promise<CredentialEventView> {
    const row = await this.prisma.credentialEvent.create({
      data: {
        tenantId: input.tenantId,
        type: input.type,
        clientId: input.clientId,
        kid: input.kid ?? null,
        reason: (input.reason ?? "").slice(0, 200),
      },
    });
    const event = toView(row);
    this.emit(event);
    const client = this.redis.client;
    if (client !== undefined) {
      try {
        await client.publish(CHANNEL, JSON.stringify({ origin: this.instanceId, event }));
      } catch {
        this.logger.warn("No se pudo difundir el evento de credencial por Redis");
      }
    }
    return event;
  }

  /** Suscripción en vivo (todos los tenants; el consumidor filtra). Devuelve la baja. */
  subscribe(listener: CredentialEventListener): () => void {
    this.listeners.add(listener);
    return () => {
      this.listeners.delete(listener);
    };
  }

  /** Eventos del tenant con `seq` mayor que `since`, en orden ascendente (polling y reanudación SSE). */
  async since(
    tenantId: string,
    since: number,
    limit = MAX_FEED_PAGE,
  ): Promise<CredentialEventView[]> {
    const rows = await this.prisma.credentialEvent.findMany({
      where: { tenantId, seq: { gt: BigInt(Math.max(0, Math.floor(since))) } },
      orderBy: { seq: "asc" },
      take: Math.min(Math.max(limit, 1), MAX_FEED_PAGE),
    });
    return rows.map(toView);
  }

  /** `seq` del último evento del tenant (0 si no hay): punto de partida de un stream sin reanudación. */
  async latestSeq(tenantId: string): Promise<number> {
    const last = await this.prisma.credentialEvent.findFirst({
      where: { tenantId },
      orderBy: { seq: "desc" },
    });
    return last === null ? 0 : Number(last.seq);
  }

  /** Borra los eventos vencidos (retención del feed). */
  async purge(olderThan: Date): Promise<number> {
    const { count } = await this.prisma.credentialEvent.deleteMany({
      where: { createdAt: { lt: olderThan } },
    });
    return count;
  }

  private emit(event: CredentialEventView): void {
    for (const listener of this.listeners) {
      try {
        listener(event);
      } catch {
        this.logger.warn("Un suscriptor del feed de revocaciones falló");
      }
    }
  }
}
