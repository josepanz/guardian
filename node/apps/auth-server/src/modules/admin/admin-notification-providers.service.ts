// Administración de proveedores de notificación definidos en base (recurso de plataforma).
// Patrón: servicio de aplicación — CRUD con borrado lógico, activar/inactivar y prueba de envío.
//  - Los `settings` no llevan secretos (whitelist por tipo, ver `provider-config.ts`).
//  - Los secretos son de SOLO ESCRITURA: se envuelven en GKB-1 con la master key y la API devuelve
//    `secretConfigured`, nunca el valor. Crear o cambiar un secreto pasa por maker-checker si el
//    tenant de origen del operador lo tiene activo; el pedido pendiente guarda solo el bloque ya
//    sellado (cifrado), jamás el secreto en claro.
//  - La prueba envía por UN proveedor (no por la cadena) a un destinatario indicado, con límite de
//    frecuencia por proveedor, ledger con el destinatario enmascarado y evento de auditoría.
import { ConflictException, Inject, Injectable, type OnModuleInit } from "@nestjs/common";
import { randomBytes } from "node:crypto";
import type { NotificationProvider as ProviderRow, Prisma } from "@prisma/client";
import type { AdminPrincipal } from "../../common/auth/principal";
import {
  PolicyViolationException,
  RateLimitedException,
} from "../../common/http/problem.exceptions";
import { currentTraceId } from "../../common/http/request-context";
import { APP_CONFIG, type AppConfig } from "../../core/config";
import { ClockService } from "../../core/crypto/clock.service";
import { PrismaService } from "../../core/prisma/prisma.service";
import { AuditService } from "../audit/audit.service";
import { NotificationService } from "../notifications/notification.service";
import type { NotificationProvider } from "../notifications/provider";
import {
  type ProviderChannel,
  type ProviderSettings,
  type ProviderType,
  buildProvider,
  channelOf,
  isProviderType,
  isValidProviderName,
  validateProvider,
} from "../notifications/provider-config";
import { ProviderSecretService } from "../notifications/provider-secret.service";
import { maskRecipient, normalizePhone } from "../notifications/recipient";
import {
  type ListOptions,
  type Page,
  decodeCursor,
  isUniqueViolation,
  notFound,
  pageLimit,
  toPage,
} from "./admin-support";
import { MakerCheckerService, type MakerPayload } from "./maker-checker.service";

export interface ProviderView {
  readonly id: string;
  readonly channel: ProviderChannel;
  readonly type: string;
  readonly name: string;
  readonly priority: number;
  readonly status: "active" | "disabled" | "deleted";
  readonly settings: unknown;
  /** Solo indica que hay un secreto guardado; el valor no se puede leer. */
  readonly secretConfigured: boolean;
  readonly createdAt: string;
  readonly updatedAt: string;
  readonly deletedAt: string | null;
}

export type ProviderWriteResult =
  | { readonly status: "applied"; readonly provider: ProviderView }
  | { readonly status: "pending"; readonly requestId: string };

export interface TestResult {
  readonly delivered: boolean;
  readonly errorCode?: "TIMEOUT" | "PROVIDER_ERROR";
}

export interface CreateProviderInput {
  readonly channel: ProviderChannel;
  readonly type: string;
  readonly name: string;
  readonly priority?: number | undefined;
  readonly status?: "active" | "disabled" | undefined;
  readonly settings?: unknown;
  readonly secret?: unknown;
}

export interface UpdateProviderInput {
  readonly name?: string | undefined;
  readonly priority?: number | undefined;
  readonly settings?: unknown;
  readonly secret?: unknown;
}

const TEST_LIMIT_PER_MINUTE = 3;
const TEST_TEMPLATE = "provider-test";
const TEST_SUBJECT = "Prueba de proveedor de notificación";
const TEST_BODY = "Mensaje de prueba de un proveedor de notificación. No requiere ninguna acción.";
const SIMPLE_EMAIL = /^[^\s@<>"',;:()[\]\\]{1,64}@[A-Za-z0-9.-]{1,253}$/;

const statusOf = (r: ProviderRow): ProviderView["status"] =>
  r.deletedAt !== null ? "deleted" : r.status === "disabled" ? "disabled" : "active";

export const providerView = (r: ProviderRow): ProviderView => ({
  id: r.publicId,
  channel: r.channel,
  type: r.type,
  name: r.name,
  priority: r.priority,
  status: statusOf(r),
  settings: r.settings,
  secretConfigured: r.secretBlock !== null,
  createdAt: r.createdAt.toISOString(),
  updatedAt: r.updatedAt.toISOString(),
  deletedAt: r.deletedAt?.toISOString() ?? null,
});

const violation = (reasons: readonly string[]): PolicyViolationException =>
  new PolicyViolationException("NOTIFICATION_PROVIDER_INVALID", reasons);

const json = (v: unknown): Prisma.InputJsonObject =>
  JSON.parse(JSON.stringify(v)) as Prisma.InputJsonObject;

@Injectable()
export class AdminNotificationProvidersService implements OnModuleInit {
  constructor(
    @Inject(APP_CONFIG) private readonly config: AppConfig,
    private readonly prisma: PrismaService,
    private readonly audit: AuditService,
    private readonly clock: ClockService,
    private readonly secrets: ProviderSecretService,
    private readonly makerChecker: MakerCheckerService,
    private readonly notifications: NotificationService,
  ) {}

  onModuleInit(): void {
    this.makerChecker.register("notification-provider.create", (p) => this.applyCreate(p));
    this.makerChecker.register("notification-provider.update", (p) => this.applyUpdate(p));
  }

  // ------------------------------------------------------------ lectura

  async list(opts: ListOptions): Promise<Page<ProviderView>> {
    const limit = pageLimit(opts.limit);
    const after = decodeCursor(opts.cursor);
    const rows = await this.prisma.notificationProvider.findMany({
      where: {
        ...(opts.includeDeleted === true ? {} : { deletedAt: null }),
        ...(after === undefined ? {} : { AND: [{ id: { gt: after } }] }),
      },
      orderBy: { id: "asc" },
      take: limit + 1,
    });
    return toPage(rows, limit, providerView);
  }

  private async find(publicId: string): Promise<ProviderRow> {
    const row = await this.prisma.notificationProvider.findFirst({
      where: { publicId: publicId.slice(0, 64), deletedAt: null },
    });
    return row ?? notFound();
  }

  async get(publicId: string): Promise<ProviderView> {
    return providerView(await this.find(publicId));
  }

  // ------------------------------------------------------------ escritura

  private async makerCheckerOn(
    admin: AdminPrincipal,
    action: "notification-provider.create" | "notification-provider.update",
  ): Promise<boolean> {
    const home = await this.prisma.tenant.findFirst({ where: { id: admin.homeTenantId } });
    return this.makerChecker.requires(home, action);
  }

  async create(admin: AdminPrincipal, input: CreateProviderInput): Promise<ProviderWriteResult> {
    if (!isProviderType(input.type) || channelOf(input.type) !== input.channel) {
      throw violation(["CHANNEL_TYPE_MISMATCH"]);
    }
    const type: ProviderType = input.type;
    if (!isValidProviderName(input.name)) throw violation(["NAME_INVALID"]);
    const valid = validateProvider(type, input.settings, input.secret, false);
    if (valid.reasons.length > 0) throw violation(valid.reasons);
    const publicId = randomBytes(16).toString("base64url");
    const block =
      valid.secret === undefined ? undefined : this.secrets.seal(publicId, valid.secret);
    const data = {
      publicId,
      channel: input.channel,
      type,
      name: input.name,
      priority: input.priority ?? 100,
      status: input.status ?? "active",
      settings: json(valid.settings),
    } as const;
    if (block !== undefined && (await this.makerCheckerOn(admin, "notification-provider.create"))) {
      const { id } = await this.makerChecker.submit(
        admin.homeTenantId,
        admin,
        "notification-provider.create",
        {
          publicId,
          channel: data.channel,
          type,
          name: data.name,
          priority: String(data.priority),
          status: data.status,
          settings: JSON.stringify(valid.settings),
          secretBlock: block,
        },
      );
      return { status: "pending", requestId: id };
    }
    const row = await this.insert({ ...data, secretBlock: block ?? null });
    await this.changed(admin, "create", row);
    return { status: "applied", provider: providerView(row) };
  }

  private async insert(
    data: Prisma.NotificationProviderUncheckedCreateInput,
  ): Promise<ProviderRow> {
    try {
      return await this.prisma.notificationProvider.create({ data });
    } catch (e) {
      if (isUniqueViolation(e)) throw new ConflictException();
      throw e;
    }
  }

  /** Ejecutor del maker-checker: revalida (el pedido vive un rato) y da de alta. */
  private async applyCreate(p: MakerPayload): Promise<void> {
    const type = p.type;
    if (!isProviderType(type) || channelOf(type) !== p.channel) throw new ConflictException();
    const settings: unknown = JSON.parse(p.settings ?? "null");
    const valid = validateProvider(type, settings, undefined, p.secretBlock !== undefined);
    if (valid.reasons.length > 0 || !isValidProviderName(p.name) || p.publicId === undefined) {
      throw new ConflictException();
    }
    const row = await this.insert({
      publicId: p.publicId,
      channel: channelOf(type),
      type,
      name: p.name,
      priority: Number(p.priority ?? "100"),
      status: p.status === "disabled" ? "disabled" : "active",
      settings: json(valid.settings),
      secretBlock: p.secretBlock ?? null,
    });
    await this.notifications.invalidateProviders(row.channel);
  }

  async update(
    admin: AdminPrincipal,
    publicId: string,
    input: UpdateProviderInput,
  ): Promise<ProviderWriteResult> {
    const row = await this.find(publicId);
    if (input.name !== undefined && !isValidProviderName(input.name))
      throw violation(["NAME_INVALID"]);
    const type = isProviderType(row.type) ? row.type : undefined;
    if (type === undefined) throw new ConflictException();
    const settings = input.settings ?? row.settings;
    const valid = validateProvider(type, settings, input.secret, row.secretBlock !== null);
    if (valid.reasons.length > 0) throw violation(valid.reasons);
    const block =
      valid.secret === undefined ? undefined : this.secrets.seal(row.publicId, valid.secret);
    if (block !== undefined && (await this.makerCheckerOn(admin, "notification-provider.update"))) {
      const { id } = await this.makerChecker.submit(
        admin.homeTenantId,
        admin,
        "notification-provider.update",
        {
          providerId: row.publicId,
          ...(input.name === undefined ? {} : { name: input.name }),
          ...(input.priority === undefined ? {} : { priority: String(input.priority) }),
          ...(input.settings === undefined ? {} : { settings: JSON.stringify(valid.settings) }),
          secretBlock: block,
        },
      );
      return { status: "pending", requestId: id };
    }
    const updated = await this.write(row, {
      ...(input.name === undefined ? {} : { name: input.name }),
      ...(input.priority === undefined ? {} : { priority: input.priority }),
      ...(input.settings === undefined ? {} : { settings: json(valid.settings) }),
      ...(block === undefined ? {} : { secretBlock: block }),
    });
    await this.changed(admin, block === undefined ? "update" : "update-secret", updated);
    return { status: "applied", provider: providerView(updated) };
  }

  private async write(
    row: ProviderRow,
    data: Prisma.NotificationProviderUncheckedUpdateInput,
  ): Promise<ProviderRow> {
    try {
      return await this.prisma.notificationProvider.update({ where: { id: row.id }, data });
    } catch (e) {
      if (isUniqueViolation(e)) throw new ConflictException();
      throw e;
    }
  }

  private async applyUpdate(p: MakerPayload): Promise<void> {
    const row = await this.prisma.notificationProvider.findFirst({
      where: { publicId: (p.providerId ?? "").slice(0, 64), deletedAt: null },
    });
    if (row === null || !isProviderType(row.type)) throw new ConflictException();
    const settings: unknown = p.settings === undefined ? row.settings : JSON.parse(p.settings);
    const valid = validateProvider(row.type, settings, undefined, true);
    if (valid.reasons.length > 0 || (p.name !== undefined && !isValidProviderName(p.name))) {
      throw new ConflictException();
    }
    await this.write(row, {
      ...(p.name === undefined ? {} : { name: p.name }),
      ...(p.priority === undefined ? {} : { priority: Number(p.priority) }),
      ...(p.settings === undefined ? {} : { settings: json(valid.settings) }),
      ...(p.secretBlock === undefined ? {} : { secretBlock: p.secretBlock }),
    });
    await this.notifications.invalidateProviders(row.channel);
  }

  async setStatus(
    admin: AdminPrincipal,
    publicId: string,
    status: "active" | "disabled",
  ): Promise<ProviderView> {
    const row = await this.find(publicId);
    const updated = await this.write(row, { status });
    await this.changed(admin, status === "active" ? "enable" : "disable", updated);
    return providerView(updated);
  }

  /** Borrado lógico: queda inactivo, sin su secreto (no hay restauración de secretos). */
  async remove(admin: AdminPrincipal, publicId: string): Promise<void> {
    const row = await this.find(publicId);
    const updated = await this.write(row, {
      status: "deleted",
      deletedAt: this.clock.nowDate(),
      secretBlock: null,
    });
    await this.changed(admin, "delete", updated);
  }

  private async changed(admin: AdminPrincipal, action: string, row: ProviderRow): Promise<void> {
    await this.notifications.invalidateProviders(row.channel);
    await this.audit.recordSafe({
      scope: `tenant:${admin.tenantPublicId}`,
      tenantId: admin.tenantId,
      actor: `user:${admin.userPublicId}`,
      action: `admin.notification-providers.${action}`,
      resource: `notification-provider:${row.publicId}`,
      outcome: "success",
    });
  }

  // ------------------------------------------------------------ prueba de envío

  async test(admin: AdminPrincipal, publicId: string, toRaw: string): Promise<TestResult> {
    const row = await this.find(publicId);
    const type = isProviderType(row.type) ? row.type : undefined;
    const to =
      row.channel === "sms"
        ? normalizePhone(toRaw, this.config.notifications.defaultPhonePrefix)
        : SIMPLE_EMAIL.test(toRaw) && toRaw.length <= 254
          ? toRaw
          : undefined;
    if (type === undefined || to === undefined) throw violation(["RECIPIENT_INVALID"]);
    const since = new Date(this.clock.nowDate().getTime() - 60_000);
    const recent = await this.prisma.notificationLog.count({
      where: {
        tenantId: admin.tenantId,
        template: TEST_TEMPLATE,
        provider: row.name,
        createdAt: { gte: since },
      },
    });
    if (recent >= TEST_LIMIT_PER_MINUTE) throw new RateLimitedException(60);

    const secret = row.secretBlock === null ? {} : this.secrets.open(row.publicId, row.secretBlock);
    const settings = row.settings as ProviderSettings;
    const provider: NotificationProvider | undefined =
      secret === undefined ? undefined : buildProvider(row.name, type, settings, secret);
    if (provider === undefined) throw violation(["PROVIDER_UNUSABLE"]);

    const masked = maskRecipient(to);
    let errorCode: TestResult["errorCode"];
    try {
      await this.withTimeout(
        provider.send({
          channel: row.channel,
          to,
          subject: TEST_SUBJECT,
          text: TEST_BODY,
          notification: {
            channel: row.channel,
            to,
            template: "otp",
            tenantSlug: "provider-test",
            vars: {},
          },
        }),
      );
    } catch (e) {
      errorCode = e instanceof Error && e.message === "TIMEOUT" ? "TIMEOUT" : "PROVIDER_ERROR";
    }
    const traceId = currentTraceId();
    await this.prisma.notificationLog.create({
      data: {
        tenantId: admin.tenantId,
        channel: row.channel,
        provider: row.name,
        recipientMasked: masked,
        template: TEST_TEMPLATE,
        status: errorCode === undefined ? "sent" : "failed",
        attempt: 1,
        ...(errorCode === undefined ? {} : { errorCode }),
        ...(traceId === undefined ? {} : { traceId }),
      },
    });
    await this.audit.recordSafe({
      scope: `tenant:${admin.tenantPublicId}`,
      tenantId: admin.tenantId,
      actor: `user:${admin.userPublicId}`,
      action: "admin.notification-providers.test",
      resource: `notification-provider:${row.publicId}`,
      outcome: errorCode === undefined ? "success" : "failure",
      reason: errorCode ?? "",
    });
    return errorCode === undefined ? { delivered: true } : { delivered: false, errorCode };
  }

  private withTimeout(work: Promise<void>): Promise<void> {
    let timer: NodeJS.Timeout | undefined;
    const timeout = new Promise<never>((_, reject) => {
      timer = setTimeout(() => {
        reject(new Error("TIMEOUT"));
      }, this.config.notifications.providerTimeoutMs);
    });
    return Promise.race([work, timeout]).finally(() => {
      clearTimeout(timer);
    });
  }
}
