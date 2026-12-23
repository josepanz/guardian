// Administración de usuarios de un tenant. Patrón: servicio de aplicación — todo acotado por
// `tenantId` (anti-BOLA: un usuario de otro tenant es 404). El alta crea usuario, credencial
// (con la política NIST) y membresía en una transacción; desactivar o borrar revoca sus sesiones.
// Salida con DTO explícito: nunca hashes ni campos internos.
import { ConflictException, Injectable } from "@nestjs/common";
import type { User } from "@prisma/client";
import { hashPassword } from "@josepanz/guardian-core";
import type { AdminPrincipal } from "../../common/auth/principal";
import { PolicyViolationException } from "../../common/http/problem.exceptions";
import { ClockService } from "../../core/crypto/clock.service";
import { PrismaService } from "../../core/prisma/prisma.service";
import { AuditService } from "../audit/audit.service";
import { attributeFilter, type AttributeMap } from "../attributes/attribute-rules";
import { AttributesService, toJson, type EntityAttributes } from "../attributes/attributes.service";
import { EmailRuleFlowsService } from "../email-rules/email-rule-flows.service";
import { SessionService } from "../session/session.service";
import { WebhookEventsService } from "../webhooks/webhook-events.service";
import { PasswordPolicyService } from "../users/password-policy.service";
import {
  decodeCursor,
  isUniqueViolation,
  type ListOptions,
  notFound,
  pageLimit,
  toPage,
  type Page,
} from "./admin-support";

export interface UserView {
  readonly id: string;
  readonly email: string;
  readonly displayName: string | null;
  readonly status: string;
  readonly deletedAt: string | null;
  readonly emailVerified: boolean;
  readonly createdAt: string;
  readonly lastLoginAt: string | null;
  /** Atributos extensibles declarados por el tenant (oleada 22). */
  readonly attributes: AttributeMap;
}

const view = (u: User, attrs: EntityAttributes): UserView => ({
  id: u.publicId,
  email: u.email,
  displayName: u.displayName,
  status: u.status,
  deletedAt: u.deletedAt?.toISOString() ?? null,
  emailVerified: u.emailVerified,
  createdAt: u.createdAt.toISOString(),
  lastLoginAt: u.lastLoginAt?.toISOString() ?? null,
  attributes: attrs.view(u.attributes),
});

@Injectable()
export class AdminUsersService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly policy: PasswordPolicyService,
    private readonly sessions: SessionService,
    private readonly audit: AuditService,
    private readonly emailFlows: EmailRuleFlowsService,
    private readonly events: WebhookEventsService,
    private readonly clock: ClockService,
    private readonly attributes: AttributesService,
  ) {}

  private async find(tenantId: string, publicId: string, withDeleted = false): Promise<User> {
    const user = await this.prisma.user.findFirst({
      where: {
        tenantId,
        publicId: publicId.slice(0, 64),
        ...(withDeleted ? {} : { deletedAt: null }),
      },
    });
    return user ?? notFound();
  }

  private record(caller: AdminPrincipal, action: string, user: User): Promise<void> {
    return this.audit.recordSafe({
      scope: `tenant:${caller.tenantPublicId}`,
      tenantId: caller.tenantId,
      actor: `user:${caller.userPublicId}`,
      action: `admin.users.${action}`,
      resource: `user:${user.publicId}`,
      outcome: "success",
    });
  }

  async list(
    tenantId: string,
    opts: ListOptions & {
      readonly attrKey?: string | undefined;
      readonly attrValue?: string | undefined;
    },
  ): Promise<Page<UserView>> {
    const limit = pageLimit(opts.limit);
    const after = decodeCursor(opts.cursor);
    const attrs = await this.attributes.forEntity(tenantId, "user");
    // Filtro por atributo: solo claves declaradas y parametrizado (Prisma `path`): jamás se interpola.
    let attributeWhere: object = {};
    if (opts.attrKey !== undefined || opts.attrValue !== undefined) {
      const f = attributeFilter(attrs.defs, opts.attrKey ?? "", opts.attrValue ?? "");
      if ("problem" in f) throw new PolicyViolationException("ATTRIBUTES_INVALID", [f.problem]);
      attributeWhere = { attributes: f.filter };
    }
    const rows = await this.prisma.user.findMany({
      where: {
        tenantId,
        ...attributeWhere,
        ...(opts.includeDeleted === true ? {} : { deletedAt: null }),
        ...(after === undefined ? {} : { id: { gt: after } }),
      },
      orderBy: { id: "asc" },
      take: limit + 1,
    });
    return toPage(rows, limit, (u) => view(u, attrs));
  }

  async get(tenantId: string, publicId: string, withDeleted = false): Promise<UserView> {
    return view(
      await this.find(tenantId, publicId, withDeleted),
      await this.attributes.forEntity(tenantId, "user"),
    );
  }

  async create(
    caller: AdminPrincipal,
    input: {
      email: string;
      displayName?: string | undefined;
      password?: string | undefined;
      attributes?: Record<string, unknown> | undefined;
    },
  ): Promise<UserView> {
    // Atributos extensibles: validados contra la definición del tenant ANTES de escribir (422 por campo).
    const attrs = await this.attributes.forEntity(caller.tenantId, "user");
    const initial = attrs.initial(input.attributes, "admin");
    const email = input.email.trim().toLowerCase();
    // Reglas de email propias del tenant (oleada 16a): en `enforce`, 422 genérico sin el motivo.
    const tenant = await this.prisma.tenant.findFirst({ where: { id: caller.tenantId } });
    if (
      tenant !== null &&
      (await this.emailFlows.check(tenant, "adminCreate", email, `user:${caller.userPublicId}`)) ===
        "deny"
    ) {
      throw new PolicyViolationException("EMAIL_NOT_ALLOWED", []);
    }
    if (input.password !== undefined) {
      const verdict = await this.policy.check(input.password, [email, email.split("@")[0] ?? ""]);
      if (!verdict.ok) throw new PolicyViolationException("PASSWORD_POLICY", verdict.reasons);
    }
    const passwordHash =
      input.password === undefined ? undefined : await hashPassword(input.password);
    const source = await this.prisma.identitySource.findFirst({
      where: { tenantId: caller.tenantId, kind: "internal", deletedAt: null },
    });
    try {
      const user = await this.prisma.$transaction(async (tx) => {
        const created = await tx.user.create({
          data: {
            tenantId: caller.tenantId,
            identitySourceId: source?.id ?? null,
            email,
            displayName: input.displayName ?? null,
            status: "active",
            attributes: toJson(initial),
          },
        });
        if (passwordHash !== undefined) {
          await tx.userCredential.create({ data: { userId: created.id, passwordHash } });
        }
        await tx.tenantMembership.create({
          data: { tenantId: caller.tenantId, userId: created.id },
        });
        await this.events.emit(tx, {
          tenantId: caller.tenantId,
          type: "user.created",
          subject: created.publicId,
          data: {
            id: created.publicId,
            email: created.email,
            displayName: created.displayName,
            status: created.status,
            emailVerified: created.emailVerified,
            origin: "admin",
            attributes: initial,
          },
        });
        return created;
      });
      await this.record(caller, "create", user);
      return view(user, attrs);
    } catch (e) {
      if (isUniqueViolation(e)) throw new ConflictException();
      throw e;
    }
  }

  async update(
    caller: AdminPrincipal,
    publicId: string,
    input: {
      displayName?: string | undefined;
      status?: "active" | "disabled" | undefined;
      attributes?: Record<string, unknown> | undefined;
    },
  ): Promise<UserView> {
    const user = await this.find(caller.tenantId, publicId);
    const attrs = await this.attributes.forEntity(caller.tenantId, "user");
    const nextAttributes =
      input.attributes === undefined
        ? undefined
        : attrs.apply(user.attributes, input.attributes, "admin", "update");
    const attributesChanged =
      nextAttributes !== undefined &&
      JSON.stringify(nextAttributes) !== JSON.stringify(attrs.view(user.attributes));
    if (input.status === "disabled" && user.id === caller.userId) throw new ConflictException();
    const changes = [
      ...(input.displayName !== undefined && input.displayName !== user.displayName
        ? ["displayName"]
        : []),
      ...(input.status !== undefined && input.status !== user.status ? ["status"] : []),
      ...(attributesChanged ? ["attributes"] : []),
    ];
    const statusChanged = changes.includes("status");
    const updated = await this.prisma.$transaction(async (tx) => {
      const row = await tx.user.update({
        where: { id: user.id },
        data: {
          ...(input.displayName === undefined ? {} : { displayName: input.displayName }),
          ...(input.status === undefined ? {} : { status: input.status }),
          ...(nextAttributes !== undefined && attributesChanged
            ? { attributes: toJson(nextAttributes) }
            : {}),
        },
      });
      if (changes.length > 0) {
        await this.events.emit(tx, {
          tenantId: caller.tenantId,
          type: "user.updated",
          subject: row.publicId,
          data: {
            id: row.publicId,
            changes,
            status: row.status,
            ...(attributesChanged ? { attributes: nextAttributes } : {}),
          },
        });
        // Habilitar/deshabilitar (21a): evento propio además de `user.updated`.
        if (statusChanged && input.status !== undefined) {
          await this.events.emit(tx, {
            tenantId: caller.tenantId,
            type: input.status === "disabled" ? "user.disabled" : "user.enabled",
            subject: row.publicId,
            data: { id: row.publicId, reason: "admin", at: this.clock.nowDate().toISOString() },
          });
        }
      }
      return row;
    });
    if (input.status === "disabled") await this.sessions.revokeAllForUser(user.id, "admin");
    await this.record(caller, "update", updated);
    return view(updated, attrs);
  }

  async remove(caller: AdminPrincipal, publicId: string): Promise<void> {
    const user = await this.find(caller.tenantId, publicId);
    if (user.id === caller.userId) throw new ConflictException();
    const wasDisabled = user.status === "disabled";
    await this.prisma.$transaction(async (tx) => {
      await tx.user.update({
        where: { id: user.id },
        data: { status: "disabled", deletedAt: new Date() },
      });
      await this.events.emit(tx, {
        tenantId: caller.tenantId,
        type: "user.deleted",
        subject: user.publicId,
        data: { id: user.publicId },
      });
      // Borrar deja al usuario `disabled`: quien corta accesos escucha `user.disabled`.
      if (!wasDisabled) {
        await this.events.emit(tx, {
          tenantId: caller.tenantId,
          type: "user.disabled",
          subject: user.publicId,
          data: { id: user.publicId, reason: "deleted", at: this.clock.nowDate().toISOString() },
        });
      }
    });
    await this.sessions.revokeAllForUser(user.id, "admin");
    await this.record(caller, "delete", user);
  }

  /** Restaura un usuario borrado: vuelve `disabled` (hay que activarlo a propósito). 409 si no estaba borrado. */
  async restore(caller: AdminPrincipal, publicId: string): Promise<UserView> {
    const user = await this.find(caller.tenantId, publicId, true);
    if (user.deletedAt === null) throw new ConflictException();
    const restored = await this.prisma.$transaction(async (tx) => {
      const row = await tx.user.update({
        where: { id: user.id },
        data: { deletedAt: null, status: "disabled" },
      });
      await this.events.emit(tx, {
        tenantId: caller.tenantId,
        type: "user.restored",
        subject: row.publicId,
        data: { id: row.publicId, status: row.status },
      });
      return row;
    });
    await this.record(caller, "restore", restored);
    return view(restored, await this.attributes.forEntity(caller.tenantId, "user"));
  }
}
