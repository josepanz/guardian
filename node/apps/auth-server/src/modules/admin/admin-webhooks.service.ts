// Administración de endpoints de webhook (`WebhookEndpoint`) de un tenant. Patrón: servicio de
// aplicación con borrado lógico, restore y secreto de firma rotable.
//  - La clave de firma GRS-1 se DERIVA de la master key (`webhookSigningKey`), no se guarda: el alta y
//    la rotación la devuelven UNA vez (`signingKey`) para que el receptor la instale y ninguna lectura
//    posterior, log ni auditoría de datos la contiene.
//  - Rotar sube `secretGeneration` (atómico: `updateMany where secretGeneration = <leída>`; el que
//    pierde la carrera recibe 409) y las entregas siguientes se firman con la clave nueva; no hay gracia
//    del lado emisor: el receptor acepta las dos claves mientras migra.
//  - La URL es https (http a loopback fuera de producción) y su host debe estar en la allowlist de
//    salida (anti-SSRF): la entrega nunca sale a un host que no esté permitido.
import { ConflictException, Inject, Injectable } from "@nestjs/common";
import type { WebhookEndpoint } from "@prisma/client";
import { b62Encode, b64uDecode, randomToken } from "@josepanz/guardian-core";
import type { AdminPrincipal } from "../../common/auth/principal";
import { PolicyViolationException } from "../../common/http/problem.exceptions";
import { APP_CONFIG, type AppConfig } from "../../core/config";
import { ClockService } from "../../core/crypto/clock.service";
import { PrismaService } from "../../core/prisma/prisma.service";
import { webhookSigningId, WebhookSignerService } from "../api-clients/webhook-signer.service";
import { AuditService } from "../audit/audit.service";
import { OutboundService } from "../outbound/outbound.service";
import {
  auditAdmin,
  decodeCursor,
  isUniqueViolation,
  type ListOptions,
  notFound,
  type Page,
  pageLimit,
  toPage,
} from "./admin-support";
import { eventProblems } from "../webhooks/event-catalog";
import { isValidRedirectUri } from "./oauth-client-rules";

const MAX_EVENTS = 50;

export interface WebhookView {
  readonly id: string;
  readonly name: string;
  readonly url: string;
  readonly events: readonly string[];
  /** `active` | `paused` | `disabled` | `deleted`. */
  readonly status: string;
  readonly deletedAt: string | null;
  readonly maxRetries: number;
  readonly backoffBaseMs: number;
  readonly backoffMaxMs: number;
  readonly secretGeneration: number;
  readonly lastStatus: number | null;
  readonly lastDeliveryAt: string | null;
  readonly createdAt: string;
}

export interface SigningKeyOnce {
  /** `v<versión>.<endpointId>`: identifica la clave en la cabecera de firma. */
  readonly kid: string;
  /** Clave HMAC compartida (base64url): se muestra UNA vez. */
  readonly key: string;
  readonly generation: number;
}

export interface CreateWebhookInput {
  readonly name: string;
  readonly url: string;
  readonly events: readonly string[];
  readonly status?: "active" | "paused" | "disabled" | undefined;
  readonly maxRetries?: number | undefined;
  readonly backoffBaseMs?: number | undefined;
  readonly backoffMaxMs?: number | undefined;
}

export type UpdateWebhookInput = Partial<Omit<CreateWebhookInput, "status">>;

const view = (w: WebhookEndpoint): WebhookView => ({
  id: w.publicId,
  name: w.name,
  url: w.url,
  events: w.events,
  status: w.deletedAt === null ? w.status : "deleted",
  deletedAt: w.deletedAt?.toISOString() ?? null,
  maxRetries: w.maxRetries,
  backoffBaseMs: w.backoffBaseMs,
  backoffMaxMs: w.backoffMaxMs,
  secretGeneration: w.secretGeneration,
  lastStatus: w.lastStatus,
  lastDeliveryAt: w.lastDeliveryAt?.toISOString() ?? null,
  createdAt: w.createdAt.toISOString(),
});

@Injectable()
export class AdminWebhooksService {
  constructor(
    @Inject(APP_CONFIG) private readonly config: AppConfig,
    private readonly prisma: PrismaService,
    private readonly clock: ClockService,
    private readonly audit: AuditService,
    private readonly signer: WebhookSignerService,
    private readonly outbound: OutboundService,
  ) {}

  private async find(
    tenantId: string,
    publicId: string,
    deleted = false,
  ): Promise<WebhookEndpoint> {
    const row = await this.prisma.webhookEndpoint.findFirst({
      where: { publicId: publicId.slice(0, 64), tenantId, ...(deleted ? {} : { deletedAt: null }) },
    });
    return row ?? notFound();
  }

  /**
   * Razón cerrada por la que la URL no sirve (la pantalla la traduce): `url.format` (no es una URL
   * absoluta válida o lleva usuario/fragmento), `url.scheme` (no https; http solo a loopback fuera
   * de producción), `url.query` (lleva query), `url.host` (fuera de OUTBOUND_ALLOWED_HOSTS) o
   * `url.destination` (localhost, *.internal, IP no pública).
   */
  private urlProblem(raw: string): string | undefined {
    let u: URL;
    try {
      u = new URL(raw);
    } catch {
      return "url.format";
    }
    if (u.username !== "" || u.password !== "" || u.hash !== "" || raw.includes("#")) {
      return "url.format";
    }
    if (!/^https?:$/.test(u.protocol)) return "url.format";
    if (!isValidRedirectUri(raw, this.config.isProduction)) return "url.scheme";
    if (u.search !== "") return "url.query";
    try {
      this.outbound.assertHostAllowed(u.host);
    } catch {
      return "url.host";
    }
    try {
      this.outbound.assertDestinationShape(u);
    } catch {
      return "url.destination";
    }
    return undefined;
  }

  private problems(
    i: Pick<
      CreateWebhookInput,
      "url" | "events" | "maxRetries" | "backoffBaseMs" | "backoffMaxMs" | "name"
    >,
    /** Falso al editar sin tocar `events`: lo ya guardado (texto libre de antes) no bloquea el resto. */
    checkEvents = true,
  ): string[] {
    const out: string[] = [];
    if (i.name.trim() === "" || i.name.length > 120) out.push("name");
    const urlReason = this.urlProblem(i.url);
    if (urlReason !== undefined) out.push(urlReason);
    // Catálogo cerrado (18c): tipos conocidos y comodines de familia (`user.*`).
    if (checkEvents) out.push(...eventProblems(i.events, MAX_EVENTS));
    const base = i.backoffBaseMs ?? 500;
    const max = i.backoffMaxMs ?? 30_000;
    if ((i.maxRetries ?? 5) > 10) out.push("maxRetries");
    if (base < 100 || base > 60_000) out.push("backoffBaseMs");
    if (max < base || max > 300_000) out.push("backoffMaxMs");
    return out;
  }

  private keyOnce(tenantPublicId: string, w: WebhookEndpoint): SigningKeyOnce {
    const { kid, key } = this.signer.registrationKey(
      tenantPublicId,
      webhookSigningId(w.endpointId, w.secretGeneration),
    );
    return { kid, key, generation: w.secretGeneration };
  }

  async list(tenantId: string, opts: ListOptions): Promise<Page<WebhookView>> {
    const limit = pageLimit(opts.limit);
    const after = decodeCursor(opts.cursor);
    const rows = await this.prisma.webhookEndpoint.findMany({
      where: {
        tenantId,
        ...(opts.includeDeleted === true ? {} : { deletedAt: null }),
        ...(after === undefined ? {} : { id: { gt: after } }),
      },
      orderBy: { id: "asc" },
      take: limit + 1,
    });
    return toPage(rows, limit, view);
  }

  async get(tenantId: string, publicId: string): Promise<WebhookView> {
    return view(await this.find(tenantId, publicId));
  }

  async create(
    admin: AdminPrincipal,
    input: CreateWebhookInput,
  ): Promise<{ webhook: WebhookView; signingKey: SigningKeyOnce }> {
    const problems = this.problems(input);
    if (problems.length > 0) throw new PolicyViolationException("WEBHOOK_INVALID", problems);
    const endpointId = `wh_${b62Encode(b64uDecode(randomToken(16)).subarray(0, 12), 17)}`;
    try {
      const row = await this.prisma.webhookEndpoint.create({
        data: {
          tenantId: admin.tenantId,
          endpointId,
          name: input.name,
          url: input.url,
          events: [...input.events],
          status: input.status ?? "active",
          maxRetries: input.maxRetries ?? 5,
          backoffBaseMs: input.backoffBaseMs ?? 500,
          backoffMaxMs: input.backoffMaxMs ?? 30_000,
        },
      });
      await auditAdmin(this.audit, admin, "webhooks", "create", row.publicId);
      return { webhook: view(row), signingKey: this.keyOnce(admin.tenantPublicId, row) };
    } catch (e) {
      if (isUniqueViolation(e)) throw new ConflictException();
      throw e;
    }
  }

  async update(
    admin: AdminPrincipal,
    publicId: string,
    input: UpdateWebhookInput,
  ): Promise<WebhookView> {
    const current = await this.find(admin.tenantId, publicId);
    const merged = {
      name: input.name ?? current.name,
      url: input.url ?? current.url,
      events: input.events ?? current.events,
      maxRetries: input.maxRetries ?? current.maxRetries,
      backoffBaseMs: input.backoffBaseMs ?? current.backoffBaseMs,
      backoffMaxMs: input.backoffMaxMs ?? current.backoffMaxMs,
    };
    const problems = this.problems(merged, input.events !== undefined);
    if (problems.length > 0) throw new PolicyViolationException("WEBHOOK_INVALID", problems);
    const row = await this.prisma.webhookEndpoint.update({
      where: { id: current.id },
      data: { ...merged, events: [...merged.events] },
    });
    await auditAdmin(this.audit, admin, "webhooks", "update", row.publicId);
    return view(row);
  }

  async setStatus(
    admin: AdminPrincipal,
    publicId: string,
    status: "active" | "paused" | "disabled",
  ): Promise<WebhookView> {
    const current = await this.find(admin.tenantId, publicId);
    const row = await this.prisma.webhookEndpoint.update({
      where: { id: current.id },
      data: { status },
    });
    await auditAdmin(
      this.audit,
      admin,
      "webhooks",
      status === "active" ? "enable" : "disable",
      row.publicId,
    );
    return view(row);
  }

  /** Rota el secreto de firma: las entregas siguientes se firman con la clave nueva. */
  async rotateSecret(
    admin: AdminPrincipal,
    publicId: string,
  ): Promise<{ webhook: WebhookView; signingKey: SigningKeyOnce }> {
    const current = await this.find(admin.tenantId, publicId);
    const moved = await this.prisma.webhookEndpoint.updateMany({
      where: { id: current.id, secretGeneration: current.secretGeneration, deletedAt: null },
      data: { secretGeneration: current.secretGeneration + 1 },
    });
    if (moved.count !== 1) throw new ConflictException();
    const row = await this.find(admin.tenantId, publicId);
    await auditAdmin(this.audit, admin, "webhooks", "rotate-secret", row.publicId);
    return { webhook: view(row), signingKey: this.keyOnce(admin.tenantPublicId, row) };
  }

  async remove(admin: AdminPrincipal, publicId: string): Promise<void> {
    const current = await this.find(admin.tenantId, publicId);
    await this.prisma.webhookEndpoint.update({
      where: { id: current.id },
      data: { status: "disabled", deletedAt: this.clock.nowDate() },
    });
    await auditAdmin(this.audit, admin, "webhooks", "delete", current.publicId);
  }

  /** Restaura un webhook borrado: vuelve `disabled` y con el secreto de firma ROTADO (clave nueva). */
  async restore(
    admin: AdminPrincipal,
    publicId: string,
  ): Promise<{ webhook: WebhookView; signingKey: SigningKeyOnce }> {
    const current = await this.find(admin.tenantId, publicId, true);
    if (current.deletedAt === null) throw new ConflictException();
    try {
      const row = await this.prisma.webhookEndpoint.update({
        where: { id: current.id },
        data: {
          status: "disabled",
          deletedAt: null,
          secretGeneration: current.secretGeneration + 1,
        },
      });
      await auditAdmin(this.audit, admin, "webhooks", "restore", row.publicId);
      return { webhook: view(row), signingKey: this.keyOnce(admin.tenantPublicId, row) };
    } catch (e) {
      if (isUniqueViolation(e)) throw new ConflictException();
      throw e;
    }
  }
}
