// Mapeo de atributos de la fuente a roles y claims (reglas `map`). Patrón: reconciliador idempotente
// — en el JIT y en CADA login de un usuario de fuente externa se evalúan las reglas de la fuente
// sobre los atributos que acaba de entregar, y se resincroniza el resultado:
//  - roles: solo se tocan los `user_role` que este mecanismo creó (`assigned_by = map:<fuente>`); lo
//    asignado a mano nunca se quita ni se pisa. Un rol que ya tiene el usuario por otra vía no se
//    "adopta". Se ignoran roles inexistentes, borrados, inactivos, de sistema o PRIVILEGIADOS;
//  - claims: se guardan en `user.mapped_claims` y salen en los tokens solo si el nombre sigue en la
//    allowlist y no es reservado (se revalida al emitir);
//  - `set_attribute` (oleada 22): escribe atributos extensibles del usuario; cada valor se convierte al tipo
//    declarado y se valida contra la definición del tenant (lo que no cumple se descarta, nunca se guarda).
//    Solo agrega o cambia lo que las reglas deciden; no borra lo demás;
//  - si algo cambió, queda un evento de auditoría (`identity.mapping.sync`) con conteos, sin valores.
// Fallo cerrado: sin atributos o sin reglas que coincidan, el usuario queda sin lo que se mapeaba.
import { Inject, Injectable } from "@nestjs/common";
import type { IdentitySource, Prisma, User } from "@prisma/client";
import { APP_CONFIG, type AppConfig } from "../../core/config";
import { PrismaService } from "../../core/prisma/prisma.service";
import { AuditService } from "../audit/audit.service";
import { applyAttributes, attributeFromCsv, valueProblem } from "../attributes/attribute-rules";
import { AttributesService, toJson } from "../attributes/attributes.service";
import { WebhookEventsService } from "../webhooks/webhook-events.service";
import {
  emittableClaims,
  evaluateMapRules,
  normalizeAttributes,
  type MappedClaims,
} from "./map-rules";

export interface MappingResult {
  readonly rolesAdded: number;
  readonly rolesRemoved: number;
  readonly claims: number;
  readonly attributes: number;
  readonly changed: boolean;
}

const sameClaims = (a: unknown, b: MappedClaims): boolean =>
  JSON.stringify(sortKeys(a)) === JSON.stringify(sortKeys(b));

function sortKeys(v: unknown): unknown {
  if (typeof v !== "object" || v === null || Array.isArray(v)) return v ?? {};
  return Object.fromEntries(Object.entries(v).sort(([x], [y]) => x.localeCompare(y)));
}

const isUniqueViolation = (e: unknown): boolean =>
  typeof e === "object" && e !== null && "code" in e && e.code === "P2002";

@Injectable()
export class IdentityMappingService {
  constructor(
    @Inject(APP_CONFIG) private readonly config: AppConfig,
    private readonly prisma: PrismaService,
    private readonly audit: AuditService,
    private readonly events: WebhookEventsService,
    private readonly attributeDefs: AttributesService,
  ) {}

  /** Nombres de atributo que las reglas vivas de la fuente necesitan (el LDAP los pide al buscar). */
  async attributeNames(source: IdentitySource): Promise<string[]> {
    const rules = await this.prisma.identitySourceMapRule.findMany({
      where: {
        identitySourceId: source.id,
        tenantId: source.tenantId,
        deletedAt: null,
        enabled: true,
      },
    });
    return [...new Set(rules.map((r) => r.attribute))];
  }

  /**
   * Atributos del usuario tras aplicar `set_attribute`, o `null` si no hay cambio. Cada valor se
   * convierte al tipo declarado y se valida; lo inválido se descarta (fallo cerrado).
   */
  private async mappedAttributes(
    tenantId: string,
    user: User,
    decided: Readonly<Record<string, readonly string[]>>,
  ): Promise<Prisma.InputJsonObject | null> {
    const keys = Object.keys(decided);
    if (keys.length === 0) return null;
    const defs = await this.attributeDefs.defs(tenantId, "user");
    const patch: Record<string, unknown> = {};
    for (const def of defs) {
      const values = decided[def.key];
      if (values === undefined || values.length === 0) continue;
      const text = def.type === "string_list" ? values.join("|") : (values[0] ?? "");
      const value = attributeFromCsv(def, text);
      if (value !== null && valueProblem(def, value) === null) patch[def.key] = value;
    }
    if (Object.keys(patch).length === 0) return null;
    const r = applyAttributes(defs, user.attributes, patch, { actor: "system", mode: "update" });
    if (!r.ok) return null;
    const same =
      JSON.stringify(r.value) ===
      JSON.stringify(
        applyAttributes(defs, user.attributes, {}, { actor: "system", mode: "update" }).value,
      );
    return same ? null : toJson(r.value);
  }

  async sync(source: IdentitySource, user: User, rawAttributes: unknown): Promise<MappingResult> {
    const rules = await this.prisma.identitySourceMapRule.findMany({
      where: { identitySourceId: source.id, tenantId: source.tenantId, deletedAt: null },
    });
    const decision = evaluateMapRules(
      rules,
      normalizeAttributes(rawAttributes),
      this.config.mapping.allowedClaims,
    );
    const tag = `map:${source.publicId}`;

    const wanted =
      decision.roleIds.length === 0
        ? []
        : await this.prisma.role.findMany({
            where: {
              tenantId: source.tenantId,
              publicId: { in: [...decision.roleIds] },
              deletedAt: null,
              status: "active",
              system: false,
              privileged: false,
            },
          });
    const wantedIds = new Set(wanted.map((r) => r.id));
    const mine = await this.prisma.userRole.findMany({
      where: { userId: user.id, tenantId: source.tenantId, assignedBy: tag },
    });
    const mineIds = new Set(mine.map((m) => m.roleId));
    const toRemove = mine.filter((m) => !wantedIds.has(m.roleId));
    const candidates = wanted.filter((r) => !mineIds.has(r.id));
    const toAdd: string[] = [];
    for (const role of candidates) {
      const held = await this.prisma.userRole.findFirst({
        where: { userId: user.id, roleId: role.id },
      });
      if (held === null) toAdd.push(role.id);
    }
    const claimsChanged = !sameClaims(
      user.mappedClaims,
      emittableClaims(decision.claims, this.config.mapping.allowedClaims),
    );
    const claims = emittableClaims(decision.claims, this.config.mapping.allowedClaims);

    const newAttributes = await this.mappedAttributes(source.tenantId, user, decision.attributes);

    const result: MappingResult = {
      rolesAdded: toAdd.length,
      rolesRemoved: toRemove.length,
      claims: Object.keys(claims).length,
      attributes: newAttributes === null ? 0 : Object.keys(decision.attributes).length,
      changed: toAdd.length > 0 || toRemove.length > 0 || claimsChanged || newAttributes !== null,
    };
    if (!result.changed) return result;
    try {
      await this.prisma.$transaction(async (tx) => {
        for (const row of toRemove) {
          await tx.userRole.deleteMany({ where: { userId: user.id, roleId: row.roleId } });
        }
        for (const roleId of toAdd) {
          await tx.userRole.create({
            data: { userId: user.id, roleId, tenantId: source.tenantId, assignedBy: tag },
          });
        }
        if (claimsChanged || newAttributes !== null) {
          await tx.user.update({
            where: { id: user.id },
            data: {
              ...(claimsChanged ? { mappedClaims: claims } : {}),
              ...(newAttributes === null ? {} : { attributes: newAttributes }),
            },
          });
        }
        if (newAttributes !== null) {
          await this.events.emit(tx, {
            tenantId: source.tenantId,
            type: "user.updated",
            subject: user.publicId,
            data: {
              id: user.publicId,
              changes: ["attributes"],
              status: user.status,
              attributes: newAttributes,
            },
          });
        }
        const changed = [
          ...toRemove.map((m) => ({ roleId: m.roleId, change: "unassigned" })),
          ...toAdd.map((roleId) => ({ roleId, change: "assigned" })),
        ];
        if (changed.length > 0) {
          const roles = await tx.role.findMany({
            where: { id: { in: changed.map((c) => c.roleId) } },
          });
          for (const c of changed) {
            const role = roles.find((r) => r.id === c.roleId);
            await this.events.emit(tx, {
              tenantId: source.tenantId,
              type: "user.roles_changed",
              subject: user.publicId,
              data: {
                id: user.publicId,
                change: c.change,
                roleId: role?.publicId ?? null,
                roleName: role?.name ?? null,
              },
            });
          }
        }
      });
    } catch (e) {
      if (isUniqueViolation(e)) return result; // otro login concurrente ya sincronizó
      throw e;
    }
    await this.audit.recordSafe({
      scope: "scope:global",
      tenantId: source.tenantId,
      actor: `user:${user.publicId}`,
      action: "identity.mapping.sync",
      resource: `identity-source:${source.publicId}`,
      outcome: "success",
      code: "IDENTITY_MAPPING_SYNCED",
      detail: {
        resourceId: source.publicId,
        rolesAdded: result.rolesAdded,
        rolesRemoved: result.rolesRemoved,
        claims: result.claims,
        attributes: result.attributes,
      },
    });
    return result;
  }
}
