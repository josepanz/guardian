// Maker-checker opcional (doble control) para cambios sensibles: asignar roles privilegiados,
// conceder permisos directos y crear tenants. Patrón: command pattern con registro de ejecutores —
// quien pide (maker) deja un `MakerCheckerRequest` pendiente con el payload; otra persona con
// `maker-checker:approve` (checker, distinta del maker) lo aprueba y recién ahí se ejecuta, o lo
// rechaza. Los pedidos vencen. Activo por `MAKER_CHECKER_ENABLED` o por tenant
// (`settings.makerChecker.enabled`). El pedido pertenece a un tenant: otro tenant ve 404.
import { ConflictException, HttpException, Inject, Injectable } from "@nestjs/common";
import type { MakerCheckerRequest, MakerCheckerStatus, Prisma, Tenant } from "@prisma/client";
import type { AdminPrincipal } from "../../common/auth/principal";
import { PolicyViolationException } from "../../common/http/problem.exceptions";
import { APP_CONFIG, type AppConfig } from "../../core/config";
import { ClockService } from "../../core/crypto/clock.service";
import { PrismaService } from "../../core/prisma/prisma.service";
import { AuditService } from "../audit/audit.service";
import { asConfig, cfgBool, cfgObject } from "../identity/source-config";
import { evaluateStepUp, stepUpError } from "../../common/auth/step-up";
import { ACR_MFA } from "../mfa/acr";
import { updateTenantSettings } from "../tenants/tenant-settings";
import { decodeCursor, notFound, pageLimit, toPage, type Page } from "./admin-support";

export type MakerAction =
  | "tenant.create"
  | "role.assign"
  | "permission.grant"
  | "notification-provider.create"
  | "notification-provider.update"
  | "master-key.rotate"
  | "master-key.retire";

/**
 * Acciones cuyo doble control decide la POLÍTICA del tenant (`settings.makerChecker`). Las demás
 * (rotación y retiro de master key) son SIEMPRE obligatorias: ninguna política las apaga.
 */
export const POLICY_ACTIONS = [
  "tenant.create",
  "role.assign",
  "permission.grant",
  "notification-provider.create",
  "notification-provider.update",
] as const;
export type PolicyAction = (typeof POLICY_ACTIONS)[number];
export const MANDATORY_ACTIONS = ["master-key.rotate", "master-key.retire"] as const;

export interface MakerCheckerPolicyView {
  /** Si el doble control está activo (documento del tenant, o `MAKER_CHECKER_ENABLED` por defecto). */
  readonly enabled: boolean;
  readonly source: "tenant" | "environment";
  /** Acciones que exigen doble control cuando está activo. */
  readonly actions: readonly PolicyAction[];
  /** Acciones que se pueden elegir en la política. */
  readonly available: readonly PolicyAction[];
  /** Acciones siempre obligatorias, fuera de la política. */
  readonly mandatory: readonly string[];
  readonly ttlSeconds: number;
}

/**
 * Quien APRUEBA (no quien rechaza) también acredita MFA reciente en TODAS las acciones: el segundo
 * control de un doble control no puede ser una contraseña sola (si no, basta una cuenta débil para
 * convalidar el pedido de un maker comprometido). Rechazar no exige nada: negarse siempre es seguro.
 */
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
  /** Código cerrado del último intento de aprobación que no se pudo ejecutar (el pedido sigue pendiente). */
  readonly lastError: string | null;
  readonly attempts: number;
  readonly expiresAt: string;
  readonly createdAt: string;
}

/**
 * Código cerrado del fallo de un ejecutor (nunca el mensaje ni datos del pedido): el código de una
 * regla de negocio (`PolicyViolationException`) o `HTTP_<estado>`; cualquier otra cosa, `EXECUTION_FAILED`.
 */
export function failureCode(err: unknown): string {
  if (err instanceof PolicyViolationException && /^[A-Z0-9_]{1,48}$/.test(err.code))
    return err.code;
  if (err instanceof HttpException) return `HTTP_${String(err.getStatus())}`;
  return "EXECUTION_FAILED";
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

  /** `true` si la política del tenant exige doble control para `action` (activo y en la lista). */
  requires(tenant: Pick<Tenant, "settings"> | null, action: PolicyAction): boolean {
    return this.isEnabled(tenant) && this.policyActions(tenant).includes(action);
  }

  private policyActions(tenant: Pick<Tenant, "settings"> | null): readonly PolicyAction[] {
    const raw = cfgObject(asConfig(tenant?.settings), "makerChecker").actions;
    if (!Array.isArray(raw)) return POLICY_ACTIONS;
    return POLICY_ACTIONS.filter((a) => raw.includes(a));
  }

  policyView(tenant: Pick<Tenant, "settings"> | null): MakerCheckerPolicyView {
    const own = cfgBool(cfgObject(asConfig(tenant?.settings), "makerChecker"), "enabled");
    return {
      enabled: this.isEnabled(tenant),
      source: own === undefined ? "environment" : "tenant",
      actions: this.policyActions(tenant),
      available: POLICY_ACTIONS,
      mandatory: MANDATORY_ACTIONS,
      ttlSeconds: this.config.makerChecker.ttlSeconds,
    };
  }

  async getPolicy(tenantId: string): Promise<MakerCheckerPolicyView> {
    const tenant = await this.prisma.tenant.findFirst({ where: { id: tenantId, deletedAt: null } });
    if (tenant === null) return notFound();
    return this.policyView(tenant);
  }

  /**
   * Reemplaza la política del tenant: `enabled` ausente vuelve al valor de entorno y `actions`
   * ausente significa todas. Una acción fuera del catálogo es 422 (no se ignora en silencio).
   */
  async putPolicy(
    admin: AdminPrincipal,
    input: {
      readonly enabled?: boolean | undefined;
      readonly actions?: readonly string[] | undefined;
    },
  ): Promise<MakerCheckerPolicyView> {
    const actions = input.actions;
    if (
      actions !== undefined &&
      (new Set(actions).size !== actions.length ||
        actions.some((a) => !(POLICY_ACTIONS as readonly string[]).includes(a)))
    ) {
      throw new PolicyViolationException("MAKER_CHECKER_POLICY_INVALID", ["actions"]);
    }
    const updated = await updateTenantSettings(this.prisma, admin.tenantId, (current) => ({
      ...(current as Prisma.InputJsonObject),
      makerChecker: {
        ...(input.enabled === undefined ? {} : { enabled: input.enabled }),
        ...(actions === undefined ? {} : { actions: [...actions] }),
      },
    }));
    if (updated === null) return notFound();
    await this.audit.recordSafe({
      scope: `tenant:${admin.tenantPublicId}`,
      tenantId: admin.tenantId,
      actor: `user:${admin.userPublicId}`,
      action: "admin.maker-checker.policy",
      resource: `tenant:${admin.tenantPublicId}`,
      outcome: "success",
    });
    return this.policyView(updated);
  }

  private view(r: MakerCheckerRequest): MakerCheckerView {
    return {
      id: r.publicId,
      action: r.action,
      status: r.status,
      requestedBy: r.requestedBy,
      decidedBy: r.decidedBy,
      lastError: r.lastErrorCode ?? null,
      attempts: r.attempts,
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

  private async execute(request: MakerCheckerRequest): Promise<void> {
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
    if (approve) {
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
        ...(approve ? { attempts: { increment: 1 } } : {}),
      },
    });
    if (claimed.count === 0) throw new ConflictException();
    if (approve) {
      try {
        await this.execute(request);
      } catch (err) {
        // Aprobar y ejecutar van juntos: si el ejecutor falla, el pedido vuelve a pendiente con el
        // código cerrado del fallo y se puede reintentar la aprobación (o rechazar).
        const code = failureCode(err);
        await this.prisma.makerCheckerRequest.updateMany({
          where: { id: request.id, status: "approved" },
          data: {
            status: "pending",
            decidedBy: null,
            decidedAt: null,
            reason: null,
            lastErrorCode: code,
          },
        });
        await this.audit.recordSafe({
          scope: `tenant:${checker.tenantPublicId}`,
          tenantId,
          actor,
          action: "maker-checker.approve",
          resource: `maker-checker:${request.publicId}`,
          outcome: "failure",
          reason: `${request.action}:${code}`.slice(0, 64),
        });
        throw err instanceof HttpException ? err : new ConflictException();
      }
      await this.prisma.makerCheckerRequest.updateMany({
        where: { id: request.id },
        data: { lastErrorCode: null },
      });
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
