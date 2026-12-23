// Importación masiva de usuarios de un tenant (oleada 20a). Patrón: servicio de aplicación — todo
// acotado por `tenantId`. Cada fila se valida por separado (hash aceptado, correo permitido, roles
// no privilegiados y que el llamador pueda conceder); la escritura va en UNA transacción por lote.
// Un usuario existente NUNCA se pisa (`skipped`). Los hashes heredados se guardan tal cual y se
// rehashean a Argon2id en el primer login correcto; no se loguean ni se auditan ni se devuelven.
import { ConflictException, Injectable } from "@nestjs/common";
import { isAcceptedImportHash } from "@josepanz/guardian-core";
import type { AdminPrincipal } from "../../common/auth/principal";
import { PrismaService } from "../../core/prisma/prisma.service";
import { PolicyViolationException } from "../../common/http/problem.exceptions";
import { AuditService } from "../audit/audit.service";
import type { AttributeMap } from "../attributes/attribute-rules";
import { AttributesService, toJson } from "../attributes/attributes.service";
import { AuthorizationService } from "../authz/authorization.service";
import { allPermissionsGranted } from "../authz/permission-matcher";
import { EmailRuleFlowsService } from "../email-rules/email-rule-flows.service";
import { WebhookEventsService } from "../webhooks/webhook-events.service";
import { isUniqueViolation } from "./admin-support";

const EMAIL_RE = /^[^\s@]{1,64}@[^\s@]{1,189}$/;
const PHONE_RE = /^[+0-9 ()\-.]{3,32}$/;

export interface ImportRow {
  readonly username: string;
  readonly email?: string | undefined;
  readonly name?: string | undefined;
  readonly phone?: string | undefined;
  readonly passwordHash?: string | undefined;
  readonly emailVerified?: boolean | undefined;
  readonly roles?: readonly string[] | undefined;
  /** Atributos extensibles (oleada 22): se validan contra la definición del tenant, fila por fila. */
  readonly attributes?: Record<string, unknown> | undefined;
}

export type ImportRejectReason =
  | "email_required"
  | "email_invalid"
  | "phone_invalid"
  | "password_hash_unsupported"
  | "email_not_allowed"
  | "role_not_found"
  | "role_privileged"
  | "role_not_allowed"
  | "attributes_invalid";

export interface ImportResult {
  readonly created: number;
  readonly skipped: number;
  readonly rejected: readonly {
    readonly index: number;
    readonly reason: ImportRejectReason;
    /** `attributes_invalid`: razones por campo (`<clave>.<razón>`), nunca valores. */
    readonly fields?: readonly string[];
  }[];
  readonly dryRun: boolean;
}

interface Accepted {
  readonly email: string;
  readonly name: string | null;
  readonly passwordHash: string | undefined;
  readonly emailVerified: boolean;
  readonly roleIds: readonly string[];
  readonly attributes: AttributeMap;
}

@Injectable()
export class AdminUsersImportService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly audit: AuditService,
    private readonly authz: AuthorizationService,
    private readonly emailFlows: EmailRuleFlowsService,
    private readonly events: WebhookEventsService,
    private readonly attributeDefs: AttributesService,
  ) {}

  async import(
    caller: AdminPrincipal,
    rows: readonly ImportRow[],
    dryRun: boolean,
  ): Promise<ImportResult> {
    const tenant = await this.prisma.tenant.findFirst({ where: { id: caller.tenantId } });
    const roles = await this.resolveRoles(caller, rows);
    const rejected: { index: number; reason: ImportRejectReason; fields?: readonly string[] }[] =
      [];
    const attrs = await this.attributeDefs.forEntity(caller.tenantId, "user");
    const accepted: Accepted[] = [];
    const seen = new Set<string>();
    let skipped = 0;

    // Correos que ya existen en el tenant (incluye borrados: el alta chocaría con la unicidad).
    const candidates = rows.map((r) => emailOf(r)).filter((e): e is string => e !== undefined);
    const existing = new Set(
      (
        await this.prisma.user.findMany({
          where: { tenantId: caller.tenantId, email: { in: [...new Set(candidates)] } },
          select: { email: true },
        })
      ).map((u) => u.email),
    );

    for (const [index, row] of rows.entries()) {
      const email = emailOf(row);
      const reject = (reason: ImportRejectReason): void => {
        rejected.push({ index, reason });
      };
      if (email === undefined) {
        reject("email_required");
        continue;
      }
      if (!EMAIL_RE.test(email)) {
        reject("email_invalid");
        continue;
      }
      if (row.phone !== undefined && !PHONE_RE.test(row.phone)) {
        reject("phone_invalid");
        continue;
      }
      if (row.passwordHash !== undefined && !isAcceptedImportHash(row.passwordHash)) {
        reject("password_hash_unsupported");
        continue;
      }
      const roleIds: string[] = [];
      let roleProblem: ImportRejectReason | undefined;
      for (const name of row.roles ?? []) {
        const found = roles.get(name);
        if (found === undefined) roleProblem = "role_not_found";
        else if (found === "privileged") roleProblem = "role_privileged";
        else if (found === "denied") roleProblem = "role_not_allowed";
        else roleIds.push(found);
        if (roleProblem !== undefined) break;
      }
      if (roleProblem !== undefined) {
        reject(roleProblem);
        continue;
      }
      if (existing.has(email) || seen.has(email)) {
        skipped += 1;
        continue;
      }
      if (
        tenant !== null &&
        (await this.emailFlows.check(
          tenant,
          "adminCreate",
          email,
          `user:${caller.userPublicId}`,
        )) === "deny"
      ) {
        reject("email_not_allowed");
        continue;
      }
      let attributes: AttributeMap;
      try {
        attributes = attrs.initial(row.attributes, "admin");
      } catch (e) {
        if (!(e instanceof PolicyViolationException)) throw e;
        rejected.push({ index, reason: "attributes_invalid", fields: e.reasons });
        continue;
      }
      seen.add(email);
      accepted.push({
        email,
        name: row.name ?? null,
        passwordHash: row.passwordHash,
        emailVerified: row.emailVerified === true,
        roleIds: [...new Set(roleIds)],
        attributes,
      });
    }

    if (!dryRun && accepted.length > 0) await this.persist(caller, accepted);
    await this.audit.recordSafe({
      scope: `tenant:${caller.tenantPublicId}`,
      tenantId: caller.tenantId,
      actor: `user:${caller.userPublicId}`,
      action: "admin.users.import",
      outcome: "success",
      detail: { created: accepted.length, skipped, rejected: rejected.length, dryRun },
    });
    return { created: accepted.length, skipped, rejected, dryRun };
  }

  /** Nombre → id del rol, o `privileged`/`denied` si no se puede conceder; ausente = no existe. */
  private async resolveRoles(
    caller: AdminPrincipal,
    rows: readonly ImportRow[],
  ): Promise<Map<string, string>> {
    const names = [...new Set(rows.flatMap((r) => r.roles ?? []))];
    const out = new Map<string, string>();
    if (names.length === 0) return out;
    const found = await this.prisma.role.findMany({
      where: { tenantId: caller.tenantId, name: { in: names }, deletedAt: null },
    });
    const links = await this.prisma.rolePermission.findMany({
      where: { roleId: { in: found.map((r) => r.id) } },
    });
    const perms = await this.prisma.permission.findMany({
      where: { id: { in: [...new Set(links.map((l) => l.permissionId))] } },
    });
    const keyById = new Map(perms.map((p) => [p.id, p.key]));
    const held = await this.authz.grantedKeys(caller.userId, caller.tenantId, {
      tenantPublicId: caller.tenantPublicId,
      subjectPublicId: caller.userPublicId,
      ip: caller.ip,
    });
    for (const role of found) {
      if (role.privileged) {
        out.set(role.name, "privileged");
        continue;
      }
      const keys = links
        .filter((l) => l.roleId === role.id)
        .map((l) => keyById.get(l.permissionId))
        .filter((k): k is string => k !== undefined);
      out.set(role.name, allPermissionsGranted(held, keys) ? role.id : "denied");
    }
    return out;
  }

  private async persist(caller: AdminPrincipal, accepted: readonly Accepted[]): Promise<void> {
    const source = await this.prisma.identitySource.findFirst({
      where: { tenantId: caller.tenantId, kind: "internal", deletedAt: null },
    });
    try {
      await this.prisma.$transaction(
        async (tx) => {
          await tx.user.createMany({
            data: accepted.map((a) => ({
              tenantId: caller.tenantId,
              identitySourceId: source?.id ?? null,
              email: a.email,
              displayName: a.name,
              emailVerified: a.emailVerified,
              status: "active" as const,
              attributes: toJson(a.attributes),
            })),
          });
          const created = await tx.user.findMany({
            where: { tenantId: caller.tenantId, email: { in: accepted.map((a) => a.email) } },
          });
          const byEmail = new Map(created.map((u) => [u.email, u]));
          const withId = accepted.flatMap((a) => {
            const user = byEmail.get(a.email);
            return user === undefined ? [] : [{ a, user }];
          });
          await tx.userCredential.createMany({
            data: withId.flatMap(({ a, user }) =>
              a.passwordHash === undefined
                ? []
                : [{ userId: user.id, passwordHash: a.passwordHash }],
            ),
          });
          await tx.tenantMembership.createMany({
            data: withId.map(({ user }) => ({ tenantId: caller.tenantId, userId: user.id })),
          });
          await tx.userRole.createMany({
            data: withId.flatMap(({ a, user }) =>
              a.roleIds.map((roleId) => ({
                userId: user.id,
                roleId,
                tenantId: caller.tenantId,
                assignedBy: `user:${caller.userPublicId}`,
              })),
            ),
          });
          for (const { user } of withId) {
            await this.events.emit(tx, {
              tenantId: caller.tenantId,
              type: "user.created",
              subject: user.publicId,
              data: {
                id: user.publicId,
                email: user.email,
                displayName: user.displayName,
                status: user.status,
                emailVerified: user.emailVerified,
                origin: "import",
                attributes: withId.find((w) => w.user.id === user.id)?.a.attributes ?? {},
              },
            });
          }
        },
        { timeout: 120_000, maxWait: 10_000 },
      );
    } catch (e) {
      // Carrera con otro alta del mismo correo: el lote entero se deshace y se puede reintentar.
      if (isUniqueViolation(e)) throw new ConflictException();
      throw e;
    }
  }
}

/** Correo efectivo de la fila, en minúsculas; el login es por correo. */
function emailOf(row: ImportRow): string | undefined {
  const raw = row.email ?? (row.username.includes("@") ? row.username : undefined);
  return raw?.trim().toLowerCase();
}
