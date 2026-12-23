// Administración de tenants. Patrón: servicio de aplicación sobre Prisma, siempre acotado por
// membresía del llamador: solo se ven los tenants de los que es miembro (404 para los demás).
// Crear un tenant aprovisiona su fuente `internal`, el rol `admin` (sistema, privilegiado, con el
// catálogo completo) y deja al creador como miembro con ese rol. Con maker-checker activo la
// creación queda pendiente de aprobación.
import { ConflictException, Inject, Injectable, type OnModuleInit } from "@nestjs/common";
import type { Prisma, Tenant } from "@prisma/client";
import type { AdminPrincipal } from "../../common/auth/principal";
import { PolicyViolationException } from "../../common/http/problem.exceptions";
import { APP_CONFIG, type AppConfig } from "../../core/config";
import { PrismaService } from "../../core/prisma/prisma.service";
import { SigningKeysService } from "../signing-keys/signing-keys.service";
import { AuditService } from "../audit/audit.service";
import { ADMIN_PERMISSIONS, ADMIN_ROLE_NAME } from "../authz/permission-catalog";
import {
  decodeCursor,
  isUniqueViolation,
  notFound,
  pageLimit,
  toPage,
  type ListOptions,
  type Page,
} from "./admin-support";
import { tenantMfaReasons } from "../mfa/mfa-policy";
import type { AttributeMap } from "../attributes/attribute-rules";
import { AttributesService, toJson } from "../attributes/attributes.service";
import { parseAuthSettings } from "../tenants/auth-settings";
import { AdminRolesService } from "./admin-roles.service";
import { MakerCheckerService, type ExecutionActor } from "./maker-checker.service";

const isRecord = (v: unknown): v is Record<string, unknown> =>
  typeof v === "object" && v !== null && !Array.isArray(v);

export interface TenantView {
  readonly id: string;
  readonly slug: string;
  readonly name: string;
  readonly status: string;
  readonly createdAt: string;
  readonly deletedAt: string | null;
  /** Política MFA vigente (documento de `settings.mfa`) o `null` si usa los defaults. */
  readonly mfa: Record<string, unknown> | null;
  /** Login sin contraseña con passkey habilitado para el tenant. */
  readonly passkeyLogin: boolean;
  /** Autoregistro de cuentas habilitado (`settings.registration.enabled`). */
  readonly registrationEnabled: boolean;
  /** Perfil de firma de tokens del tenant (los clientes lo pueden pisar). */
  readonly tokenProfile: "classic" | "hybrid" | "pq";
  /** Atributos extensibles declarados para la entidad `tenant` (oleada 22). */
  readonly attributes: AttributeMap;
}

const viewMfa = (settings: unknown): Record<string, unknown> | null =>
  isRecord(settings) && isRecord(settings.mfa) ? settings.mfa : null;

const viewRegistration = (settings: unknown): boolean =>
  isRecord(settings) && isRecord(settings.registration) && settings.registration.enabled === true;

const view = (t: Tenant, attributes: AttributeMap = {}): TenantView => ({
  id: t.publicId,
  slug: t.slug,
  name: t.name,
  status: t.status,
  createdAt: t.createdAt.toISOString(),
  deletedAt: t.deletedAt?.toISOString() ?? null,
  mfa: viewMfa(t.settings),
  passkeyLogin: parseAuthSettings(t.settings).passkeyLogin,
  registrationEnabled: viewRegistration(t.settings),
  tokenProfile: t.tokenProfile,
  attributes,
});

export type CreateTenantResult =
  | { readonly status: "created"; readonly tenant: TenantView }
  | { readonly status: "pending"; readonly requestId: string };

/** Nombres de rol cuya política MFA (`settings.mfa.roles`) difiere entre lo vigente y lo nuevo. */
function changedMfaRoles(before: unknown, after: Record<string, unknown>): string[] {
  const pick = (m: unknown): Record<string, unknown> =>
    isRecord(m) && isRecord(m.roles) ? m.roles : {};
  const a = pick(before);
  const b = pick(after);
  return [...new Set([...Object.keys(a), ...Object.keys(b)])].filter(
    (name) => JSON.stringify(a[name] ?? null) !== JSON.stringify(b[name] ?? null),
  );
}

@Injectable()
export class AdminTenantsService implements OnModuleInit {
  constructor(
    private readonly prisma: PrismaService,
    private readonly audit: AuditService,
    private readonly makerChecker: MakerCheckerService,
    @Inject(APP_CONFIG) private readonly config: AppConfig,
    private readonly signing: SigningKeysService,
    private readonly roles: AdminRolesService,
    private readonly attributes: AttributesService,
  ) {}

  private async attributesOf(t: Tenant): Promise<AttributeMap> {
    return (await this.attributes.forEntity(t.id, "tenant")).view(t.attributes);
  }

  onModuleInit(): void {
    this.makerChecker.register("tenant.create", (payload, maker) =>
      this.provision(payload.slug ?? "", payload.name ?? "", maker).then(() => undefined),
    );
  }

  async list(caller: AdminPrincipal, opts: ListOptions): Promise<Page<TenantView>> {
    const limit = pageLimit(opts.limit);
    const after = decodeCursor(opts.cursor);
    const memberships = await this.prisma.tenantMembership.findMany({
      where: { userId: caller.userId },
    });
    const rows = await this.prisma.tenant.findMany({
      where: {
        id: { in: memberships.map((m) => m.tenantId) },
        ...(opts.includeDeleted === true ? {} : { status: { not: "deleted" }, deletedAt: null }),
        ...(after === undefined ? {} : { AND: [{ id: { gt: after } }] }),
      },
      orderBy: { id: "asc" },
      take: limit + 1,
    });
    const attrs = new Map<string, AttributeMap>();
    for (const t of rows.slice(0, limit)) attrs.set(t.id, await this.attributesOf(t));
    return toPage(rows, limit, (t) => view(t, attrs.get(t.id) ?? {}));
  }

  async get(tenantId: string): Promise<TenantView> {
    const t = await this.prisma.tenant.findFirst({ where: { id: tenantId, deletedAt: null } });
    return t === null ? notFound() : view(t, await this.attributesOf(t));
  }

  async create(
    caller: AdminPrincipal,
    input: { slug: string; name: string },
  ): Promise<CreateTenantResult> {
    const home = await this.prisma.tenant.findFirst({ where: { id: caller.homeTenantId } });
    if (this.makerChecker.requires(home, "tenant.create")) {
      const { id } = await this.makerChecker.submit(caller.homeTenantId, caller, "tenant.create", {
        slug: input.slug,
        name: input.name,
      });
      return { status: "pending", requestId: id };
    }
    const tenant = await this.provision(input.slug, input.name, caller);
    await this.audit.recordSafe({
      scope: `tenant:${caller.tenantPublicId}`,
      tenantId: caller.tenantId,
      actor: `user:${caller.userPublicId}`,
      action: "admin.tenants.create",
      resource: `tenant:${tenant.publicId}`,
      outcome: "success",
    });
    return { status: "created", tenant: view(tenant) };
  }

  /** Alta completa de un tenant: fuente `internal`, rol admin con el catálogo y su primer miembro. */
  private async provision(slug: string, name: string, creator: ExecutionActor): Promise<Tenant> {
    try {
      return await this.prisma.$transaction(async (tx) => {
        const tenant = await tx.tenant.create({ data: { slug, name } });
        await tx.identitySource.create({
          data: { tenantId: tenant.id, kind: "internal", name: "internal", priority: 10 },
        });
        const role = await tx.role.create({
          data: { tenantId: tenant.id, name: ADMIN_ROLE_NAME, system: true, privileged: true },
        });
        for (const key of ADMIN_PERMISSIONS) {
          const permission =
            (await tx.permission.findFirst({ where: { key, deletedAt: null } })) ??
            (await tx.permission.create({ data: { key } }));
          await tx.rolePermission.create({
            data: { roleId: role.id, permissionId: permission.id },
          });
        }
        await tx.tenantMembership.create({
          data: { tenantId: tenant.id, userId: creator.userId },
        });
        await tx.userRole.create({
          data: {
            userId: creator.userId,
            roleId: role.id,
            tenantId: tenant.id,
            assignedBy: `user:${creator.userPublicId}`,
          },
        });
        return tenant;
      });
    } catch (e) {
      if (isUniqueViolation(e)) throw new ConflictException();
      throw e;
    }
  }

  async update(
    caller: AdminPrincipal,
    input: {
      name?: string | undefined;
      status?: "active" | "suspended" | undefined;
      mfa?: Record<string, unknown> | undefined;
      passkeyLogin?: boolean | undefined;
      registrationEnabled?: boolean | undefined;
      tokenProfile?: "classic" | "hybrid" | "pq" | undefined;
      attributes?: Record<string, unknown> | undefined;
    },
  ): Promise<TenantView> {
    const current0 = await this.prisma.tenant.findFirst({
      where: { id: caller.tenantId, deletedAt: null },
    });
    if (current0 === null) return notFound();
    // Un tenant suspendido solo admite cambiar el estado (reactivarlo): el resto es 404.
    if (
      current0.status !== "active" &&
      Object.entries(input).some(([k, v]) => k !== "status" && v !== undefined)
    ) {
      return notFound();
    }
    const attrs = await this.attributes.forEntity(caller.tenantId, "tenant");
    const nextAttributes =
      input.attributes === undefined
        ? undefined
        : attrs.apply(current0.attributes, input.attributes, "admin", "update");
    if (input.tokenProfile === "hybrid" && this.config.signing.alg !== "ES256") {
      // `hybrid` firma ES256 con la clave clásica: con RS256 no se puede cumplir (fallo cerrado).
      throw new PolicyViolationException("TENANT_INVALID", ["tokenProfile.hybrid"]);
    }
    if (input.tokenProfile === "hybrid" || input.tokenProfile === "pq") {
      await this.signing.ensurePqKey(`user:${caller.userPublicId}`);
    }
    if (input.mfa !== undefined) {
      const reasons = tenantMfaReasons(input.mfa);
      if (reasons.length > 0) throw new PolicyViolationException("TENANT_INVALID", reasons);
    }
    const touchesSettings =
      input.mfa !== undefined ||
      input.passkeyLogin !== undefined ||
      input.registrationEnabled !== undefined;
    const row = touchesSettings
      ? await this.prisma.tenant.findFirst({ where: { id: caller.tenantId } })
      : null;
    const current = isRecord(row?.settings) ? row.settings : {};
    // El documento viene de un cuerpo JSON ya validado: se reserializa para que Prisma lo acepte.
    const settings: Prisma.InputJsonObject | undefined = !touchesSettings
      ? undefined
      : {
          ...current,
          ...(input.mfa === undefined
            ? {}
            : { mfa: JSON.parse(JSON.stringify(input.mfa)) as Prisma.InputJsonObject }),
          ...(input.passkeyLogin === undefined
            ? {}
            : {
                auth: {
                  ...(isRecord(current.auth) ? current.auth : {}),
                  passkeyLogin: input.passkeyLogin,
                },
              }),
          ...(input.registrationEnabled === undefined
            ? {}
            : {
                registration: {
                  ...(isRecord(current.registration) ? current.registration : {}),
                  enabled: input.registrationEnabled,
                },
              }),
        };
    const changedRoles = input.mfa === undefined ? [] : changedMfaRoles(current.mfa, input.mfa);
    const updated = await this.prisma.$transaction(async (tx) => {
      const row = await tx.tenant.update({
        where: { id: caller.tenantId },
        data: {
          ...(input.name === undefined ? {} : { name: input.name }),
          ...(input.status === undefined ? {} : { status: input.status }),
          ...(input.tokenProfile === undefined ? {} : { tokenProfile: input.tokenProfile }),
          ...(settings === undefined ? {} : { settings }),
          ...(nextAttributes === undefined ? {} : { attributes: toJson(nextAttributes) }),
        },
      });
      // El MFA por rol vive en `settings.mfa.roles` (por nombre): cada rol cuya política cambió
      // emite `role.changed` (21a) para que las apps resincronicen lo que exigen.
      for (const name of changedRoles) {
        const role = await tx.role.findFirst({
          where: { tenantId: caller.tenantId, name, deletedAt: null },
        });
        if (role !== null) await this.roles.emitRoleChanged(tx, caller.tenantId, role, "updated");
      }
      return row;
    });
    await this.audit.recordSafe({
      scope: `tenant:${caller.tenantPublicId}`,
      tenantId: caller.tenantId,
      actor: `user:${caller.userPublicId}`,
      action:
        input.tokenProfile !== undefined
          ? "admin.tenants.update-token-profile"
          : input.mfa === undefined && input.passkeyLogin === undefined
            ? "admin.tenants.update"
            : "admin.tenants.update-mfa-policy",
      resource: `tenant:${updated.publicId}`,
      outcome: "success",
    });
    return view(updated, attrs.view(updated.attributes));
  }

  /**
   * Restaura un tenant borrado (vuelve `active`). Lo pide un miembro del tenant borrado desde otro
   * tenant de origen: el guard no deja operar sobre un tenant borrado, así que la ruta no lleva
   * `:tenantId` y el tenant a restaurar se indica por su id público. Lo ajeno y lo inexistente son
   * 404; si no estaba borrado, 409.
   */
  async restore(caller: AdminPrincipal, publicId: string): Promise<TenantView> {
    const tenant = await this.prisma.tenant.findFirst({
      where: { publicId: publicId.slice(0, 64) },
    });
    const member =
      tenant === null
        ? null
        : await this.prisma.tenantMembership.findFirst({
            where: { tenantId: tenant.id, userId: caller.userId },
          });
    if (tenant === null || member === null) return notFound();
    if (tenant.deletedAt === null) throw new ConflictException();
    const restored = await this.prisma.tenant.update({
      where: { id: tenant.id },
      data: { status: "active", deletedAt: null },
    });
    await this.audit.recordSafe({
      scope: `tenant:${caller.tenantPublicId}`,
      tenantId: caller.tenantId,
      actor: `user:${caller.userPublicId}`,
      action: "admin.tenants.restore",
      resource: `tenant:${restored.publicId}`,
      outcome: "success",
    });
    return view(restored, await this.attributesOf(restored));
  }

  async remove(caller: AdminPrincipal): Promise<void> {
    await this.get(caller.tenantId);
    await this.prisma.tenant.update({
      where: { id: caller.tenantId },
      data: { status: "deleted", deletedAt: new Date() },
    });
    await this.audit.recordSafe({
      scope: `tenant:${caller.tenantPublicId}`,
      tenantId: caller.tenantId,
      actor: `user:${caller.userPublicId}`,
      action: "admin.tenants.delete",
      resource: `tenant:${caller.tenantPublicId}`,
      outcome: "success",
    });
  }
}
