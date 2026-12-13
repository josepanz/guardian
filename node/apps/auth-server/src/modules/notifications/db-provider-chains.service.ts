// Cadenas de proveedores definidas en base. Patrón: cache-aside con firma — por canal se mantiene
// un `FailoverSender` (con sus circuit breakers) armado con los proveedores activos de la base por
// prioridad. Para no releer secretos en cada envío, la caché corta (Redis si hay, memoria si no)
// guarda solo la FIRMA de la lista (ids, versión de auditoría y prioridad): si cambia, este pod
// reconstruye la cadena; el administrador invalida la caché en cada cambio y todos los pods lo ven.
// Nunca entra en la caché ni en un log un secreto. Un proveedor que no abre o no valida se omite
// (fallo cerrado por proveedor); si no queda ninguno, el llamador usa la cadena de entorno.
import { Inject, Injectable, Logger, type OnModuleDestroy } from "@nestjs/common";
import { APP_CONFIG, type AppConfig } from "../../core/config";
import { PrismaService } from "../../core/prisma/prisma.service";
import { ConfigCacheService } from "../platform-settings/config-cache.service";
import { FailoverSender } from "./failover-sender";
import {
  type ProviderChannel,
  type ProviderSettings,
  buildProvider,
  isProviderType,
} from "./provider-config";
import { ProviderSecretService } from "./provider-secret.service";
import type { NotificationProvider } from "./provider";

interface Built {
  readonly signature: string;
  readonly sender: FailoverSender | undefined;
}

const sigKey = (channel: ProviderChannel): string => `notification-providers:sig:${channel}`;

@Injectable()
export class DbProviderChains implements OnModuleDestroy {
  private readonly logger = new Logger(DbProviderChains.name);
  private readonly built = new Map<ProviderChannel, Built>();
  private readonly building = new Map<ProviderChannel, Promise<Built>>();

  constructor(
    @Inject(APP_CONFIG) private readonly config: AppConfig,
    private readonly prisma: PrismaService,
    private readonly cache: ConfigCacheService,
    private readonly secrets: ProviderSecretService,
  ) {}

  onModuleDestroy(): void {
    for (const b of this.built.values()) b.sender?.shutdown();
    this.built.clear();
  }

  /** Cadena de la base para el canal, o `undefined` si no hay ningún proveedor utilizable. */
  async senderFor(channel: ProviderChannel): Promise<FailoverSender | undefined> {
    const signature = await this.signature(channel);
    const current = this.built.get(channel);
    if (current?.signature === signature) return current.sender;
    let pending = this.building.get(channel);
    if (pending === undefined) {
      pending = this.rebuild(channel, signature).finally(() => this.building.delete(channel));
      this.building.set(channel, pending);
    }
    return (await pending).sender;
  }

  /** Cambio de proveedores: fuerza releer en este pod y, vía caché compartida, en los demás. */
  async invalidate(channel: ProviderChannel): Promise<void> {
    await this.cache.invalidate(sigKey(channel));
    const old = this.built.get(channel);
    this.built.delete(channel);
    old?.sender?.shutdown();
  }

  /** Estado de la cadena vigente de la base (sin credenciales); vacío si no hay. */
  async status(
    channel: ProviderChannel,
  ): Promise<readonly { readonly name: string; readonly state: string }[]> {
    const sender = await this.senderFor(channel);
    return sender === undefined
      ? []
      : sender.providerNames.map((name) => ({ name, state: sender.stateOf(name) }));
  }

  private async signature(channel: ProviderChannel): Promise<string> {
    const cached = await this.cache.get(sigKey(channel));
    if (cached.hit && typeof cached.value === "string") return cached.value;
    const rows = await this.prisma.notificationProvider.findMany({
      where: { channel, status: "active", deletedAt: null },
      orderBy: [{ priority: "asc" }, { id: "asc" }],
    });
    const signature = rows
      .map((r) => `${r.id}:${String(r.audVersion)}:${String(r.priority)}`)
      .join("|");
    await this.cache.set(sigKey(channel), signature);
    return signature;
  }

  private async rebuild(channel: ProviderChannel, signature: string): Promise<Built> {
    const rows = await this.prisma.notificationProvider.findMany({
      where: { channel, status: "active", deletedAt: null },
      orderBy: [{ priority: "asc" }, { id: "asc" }],
    });
    const chain: NotificationProvider[] = [];
    for (const row of rows) {
      const secret =
        row.secretBlock === null ? {} : this.secrets.open(row.publicId, row.secretBlock);
      const settings = row.settings;
      const usable =
        secret !== undefined &&
        isProviderType(row.type) &&
        typeof settings === "object" &&
        settings !== null &&
        !Array.isArray(settings)
          ? buildProvider(row.name, row.type, settings as ProviderSettings, secret)
          : undefined;
      if (usable === undefined) {
        this.logger.warn(`proveedor ${row.name} omitido: configuración o secreto no utilizable`);
        continue;
      }
      chain.push(usable);
    }
    const n = this.config.notifications;
    const sender =
      chain.length === 0
        ? undefined
        : new FailoverSender(chain, {
            timeoutMs: n.providerTimeoutMs,
            errorThresholdPercentage: n.breaker.errorThresholdPercentage,
            volumeThreshold: n.breaker.volumeThreshold,
            resetTimeoutMs: n.breaker.resetTimeoutMs,
          });
    this.built.get(channel)?.sender?.shutdown();
    const built: Built = { signature, sender };
    this.built.set(channel, built);
    return built;
  }
}
