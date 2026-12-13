// Maker-checker opcional (doble control) para cambios sensibles: asignar roles privilegiados,
// conceder permisos directos y crear tenants. Patrón: command pattern con registro de ejecutores —
// quien pide (maker) deja un `MakerCheckerRequest` pendiente con el payload; otra persona con
// `maker-checker:approve` (checker, distinta del maker) lo aprueba y recién ahí se ejecuta, o lo
// rechaza. Los pedidos vencen. Activo por `MAKER_CHECKER_ENABLED` o por tenant
// (`settings.makerChecker.enabled`). El pedido pertenece a un tenant: otro tenant ve 404.
import { ConflictException, Inject, Injectable } from "@nestjs/common";
import type { MakerCheckerRequest, MakerCheckerStatus, Tenant } from "@prisma/client";
import type { AdminPrincipal } from "../../common/auth/principal";
import { APP_CONFIG, type AppConfig } from "../../core/config";
import { ClockService } from "../../core/crypto/clock.service";
import { PrismaService } from "../../core/prisma/prisma.service";
import { AuditService } from "../audit/audit.service";
import { asConfig, cfgBool, cfgObject } from "../identity/source-config";
import { evaluateStepUp, stepUpError } from "../../common/auth/step-up";
import { ACR_MFA } from "../mfa/acr";
import { decodeCursor, notFound, pageLimit, toPage, type Page } from "./admin-support";

export type MakerAction =
  | "tenant.create"
  | "role.assign"
  | "permission.grant"
  | "notification-provider.create"
  | "notification-provider.update"
  | "master-key.rotate"
  | "master-key.retire";

/** Acciones que, además de otra persona, exigen step-up MFA reciente en quien aprueba. */
const STEP_UP_ON_APPROVAL: ReadonlySet<MakerAction> = new Set([
  "master-key.rotate",
  "master-key.retire",
]);
const APPROVAL_STEP_UP = { acr: ACR_MFA, maxAge: 900 } as const;
export interface ExecutionActor {
  readonly userId: string;
  readonly userPublicId: string;
}

/** Payload del pedido: solo cadenas (ids públicos, slugs, fechas ISO); se revalida al ejecutar. */
export type MakerPayload = Readonly<Record<string, string>>;

export type MakerExecutor = (payload: MakerPayload, maker: ExecutionActor) => Promise<void>;

export interface MakerCheckerView {
  readonly id: string;
  readonly action: string;
  readonly status: string;
  readonly requestedBy: string;
  readonly decidedBy: string | null;
  readonly expiresAt: string;
  readonly createdAt: string;
}

@Injectable()
export class MakerCheckerService {
  private readonly executors = new Map<MakerAction, MakerExecutor>();

  constructor(
    @Inject(APP_CONFIG) private readonly config: AppConfig,
    private readonly prisma: PrismaService,
    private readonly clock: ClockService,
    private readonly audit: AuditService,
  ) {}

  register(action: MakerAction, executor: MakerExecutor): void {
    this.executors.set(action, executor);
  }

  isEnabled(tenant: Pick<Tenant, "settings"> | null): boolean {
    const own = cfgBool(cfgObject(asConfig(tenant?.settings), "makerChecker"), "enabled");
    return own ?? this.config.makerChecker.enabled;
  }

  private view(r: MakerCheckerRequest): MakerCheckerView {
    return {
      id: r.publicId,
      action: r.action,
      status: r.status,
      requestedBy: r.requestedBy,
      decidedBy: r.decidedBy,
      expiresAt: r.expiresAt.toISOString(),
      createdAt: r.createdAt.toISOString(),
    };
  }

  /** Deja el pedido pendiente y devuelve su id público. */
  async submit(
    tenantId: string,
    maker: AdminPrincipal,
    action: MakerAction,
    payload: MakerPayload,
  ): Promise<{ id: string }> {
    const row = await this.prisma.makerCheckerRequest.create({
      data: {
        tenantId,
        action,
        payload: { ...payload },
        requestedBy: `user:${maker.userPublicId}`,
        expiresAt: new Date(
          this.clock.nowDate().getTime() + this.config.makerChecker.ttlSeconds * 1000,
        ),
      },
    });
    await this.audit.recordSafe({
      scope: `tenant:${maker.tenantPublicId}`,
      tenantId,
      actor: `user:${maker.userPublicId}`,
      action: "maker-checker.submit",
      resource: `maker-checker:${row.publicId}`,
      outcome: "success",
      reason: action,
    });
    return { id: row.publicId };
  }

  async list(
    tenantId: string,
    opts: {
      status?: MakerCheckerStatus | undefined;
      limit?: number | undefined;
      cursor?: string | undefined;
    },
  ): Promise<Page<MakerCheckerView>> {
    const limit = pageLimit(opts.limit);
    const after = decodeCursor(opts.cursor);
    const rows = await this.prisma.makerCheckerRequest.findMany({
      where: {
        tenantId,
        ...(opts.status === undefined ? {} : { status: opts.status }),
        ...(after === undefined ? {} : { id: { gt: after } }),
      },
      orderBy: { id: "asc" },
      take: limit + 1,
    });
    return toPage(rows, limit, (r) => this.view(r));
  }

  /** Aprueba (y ejecuta) o rechaza. El checker no puede ser el maker. */
  async decide(
    tenantId: string,
    checker: AdminPrincipal,
    requestPublicId: string,
    approve: boolean,
    reason?: string,
  ): Promise<MakerCheckerView> {
    const request = await this.prisma.makerCheckerRequest.findFirst({
      where: { publicId: requestPublicId.slice(0, 64), tenantId },
    });
    if (request === null) return notFound();
    const now = this.clock.nowDate();
    if (request.status !== "pending" || request.expiresAt.getTime() <= now.getTime()) {
      throw new ConflictException();
    }
    const actor = `user:${checker.userPublicId}`;
    if (request.requestedBy === actor) throw new ConflictException(); // el maker no se aprueba a sí mismo
    if (approve && STEP_UP_ON_APPROVAL.has(request.action as MakerAction)) {
      const verdict = evaluateStepUp(
        { acr: checker.acr, authTime: checker.authTime },
        APPROVAL_STEP_UP,
        this.clock.nowSeconds(),
      );
      if (!verdict.ok) throw stepUpError(APPROVAL_STEP_UP, verdict.acrOk);
    }
    // Decisión atómica: solo un checker gana un pedido pendiente.
    const claimed = await this.prisma.makerCheckerRequest.updateMany({
      where: { id: request.id, status: "pending" },
      data: {
        status: approve ? "approved" : "rejected",
        decidedBy: actor,
        decidedAt: now,
        reason: reason ?? null,
      },
    });
    if (claimed.count === 0) throw new ConflictException();
    if (approve) {
      const executor = this.executors.get(request.action as MakerAction);
      const makerPublicId = request.requestedBy.replace(/^user:/, "");
      const maker = await this.prisma.user.findFirst({ where: { publicId: makerPublicId } });
      if (executor === undefined || maker === null) throw new ConflictException();
      const payload = Object.fromEntries(
        Object.entries(asConfig(request.payload)).filter(
          (e): e is [string, string] => typeof e[1] === "string",
        ),
      );
      await executor(payload, { userId: maker.id, userPublicId: maker.publicId });
    }
    await this.audit.recordSafe({
      scope: `tenant:${checker.tenantPublicId}`,
      tenantId,
      actor,
      action: approve ? "maker-checker.approve" : "maker-checker.reject",
      resource: `maker-checker:${request.publicId}`,
      outcome: "success",
      reason: request.action,
    });
    const updated = await this.prisma.makerCheckerRequest.findFirst({ where: { id: request.id } });
    return this.view(updated ?? request);
  }
}
