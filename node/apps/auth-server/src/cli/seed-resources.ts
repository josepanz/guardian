// `resources` del seed.json (oleada 18b): recursos (APIs) del integrador con su catálogo de permisos y
// la asignación a roles del tenant de plataforma. Patrón: parseo puro (razones por nombre de campo,
// nunca valores) + aplicación idempotente dentro de la transacción del seed:
//  - solo AGREGA: un recurso, permiso o asignación que ya existe no se toca, y nada se borra ni se
//    reactiva (un recurso con borrado lógico NO se resucita: se restaura por la API);
//  - un rol nombrado que no existe se crea como rol común (no de sistema, no privilegiado);
//  - el resultado son solo conteos.
import type { Prisma } from "@prisma/client";
import {
  descriptionProblem,
  isValidResourceIdentifier,
  isValidResourcePermissionKey,
  MAX_PERMISSIONS_PER_RESOURCE,
  normalizeDescription,
  type PermissionDescription,
} from "../modules/resources/resource-rules";

export interface ResourceSeed {
  readonly identifier: string;
  readonly name: string;
  readonly permissions: readonly { key: string; description: PermissionDescription | null }[];
  /** `nombre de rol` -> claves del catálogo que recibe. */
  readonly roles: Readonly<Record<string, readonly string[]>>;
}

export interface ResourceSeedReport {
  readonly resourcesCreated: number;
  readonly permissionsAdded: number;
  readonly grantsAdded: number;
}

const MAX_RESOURCES = 50;
const MAX_ROLE_NAME = 64;

const isRecord = (v: unknown): v is Record<string, unknown> =>
  typeof v === "object" && v !== null && !Array.isArray(v);

function parsePermissions(
  raw: unknown,
  at: string,
  problems: string[],
): ResourceSeed["permissions"] {
  if (raw === undefined) return [];
  if (!Array.isArray(raw) || raw.length > MAX_PERMISSIONS_PER_RESOURCE) {
    problems.push(`${at}.permissions: lista inválida`);
    return [];
  }
  const out: { key: string; description: PermissionDescription | null }[] = [];
  for (const item of raw) {
    // Forma corta: una cadena es la clave sin descripción.
    const key = typeof item === "string" ? item : isRecord(item) ? item.key : undefined;
    const description = isRecord(item) ? item.description : undefined;
    if (typeof key !== "string" || !isValidResourcePermissionKey(key)) {
      problems.push(`${at}.permissions: clave inválida`);
    } else if (descriptionProblem(description) !== null) {
      problems.push(`${at}.permissions: descripción inválida`);
    } else if (out.some((o) => o.key === key)) {
      problems.push(`${at}.permissions: clave repetida`);
    } else {
      out.push({ key, description: normalizeDescription(description) });
    }
  }
  return out;
}

function parseRoles(
  raw: unknown,
  catalog: ReadonlySet<string>,
  at: string,
  problems: string[],
): ResourceSeed["roles"] {
  if (raw === undefined) return {};
  if (!isRecord(raw)) {
    problems.push(`${at}.roles: debe ser un objeto`);
    return {};
  }
  const out: Record<string, string[]> = {};
  for (const [role, keys] of Object.entries(raw)) {
    if (role === "" || role.length > MAX_ROLE_NAME) {
      problems.push(`${at}.roles: nombre de rol inválido`);
    } else if (
      !Array.isArray(keys) ||
      !keys.every((k) => typeof k === "string" && catalog.has(k))
    ) {
      problems.push(`${at}.roles.${role}: solo claves del catálogo del recurso`);
    } else {
      out[role] = [...new Set(keys as string[])];
    }
  }
  return out;
}

/** `resources` del seed.json -> lista validada (los problemas se agregan a `problems`). */
export function parseResources(raw: unknown, problems: string[]): readonly ResourceSeed[] {
  if (raw === undefined) return [];
  if (!Array.isArray(raw) || raw.length > MAX_RESOURCES) {
    problems.push("seed.json resources: lista inválida");
    return [];
  }
  const out: ResourceSeed[] = [];
  raw.forEach((item, i) => {
    const at = `seed.json resources[${String(i)}]`;
    if (!isRecord(item)) {
      problems.push(`${at}: debe ser un objeto`);
      return;
    }
    const { identifier, name } = item;
    if (typeof identifier !== "string" || !isValidResourceIdentifier(identifier)) {
      problems.push(`${at}.identifier: inválido`);
      return;
    }
    if (out.some((o) => o.identifier === identifier)) {
      problems.push(`${at}.identifier: repetido`);
      return;
    }
    if (typeof name !== "string" || name.trim() === "" || name.length > 120) {
      problems.push(`${at}.name: inválido`);
      return;
    }
    const permissions = parsePermissions(item.permissions, at, problems);
    const roles = parseRoles(item.roles, new Set(permissions.map((p) => p.key)), at, problems);
    out.push({ identifier, name: name.trim(), permissions, roles });
  });
  return out;
}

type Tx = Prisma.TransactionClient;

/** Aplica los recursos del seed al tenant dado. Idempotente: solo agrega lo que falta. */
export async function applyResources(
  tx: Tx,
  tenantId: string,
  seeds: readonly ResourceSeed[],
): Promise<ResourceSeedReport> {
  let resourcesCreated = 0;
  let permissionsAdded = 0;
  let grantsAdded = 0;
  for (const seed of seeds) {
    const found = await tx.resourceServer.findFirst({
      where: { tenantId, identifier: seed.identifier },
      orderBy: { createdAt: "desc" },
    });
    // Un recurso con borrado lógico no se resucita: se restaura por la API.
    if (found?.deletedAt !== null && found !== null) continue;
    const resource =
      found ??
      (await tx.resourceServer.create({
        data: { tenantId, identifier: seed.identifier, name: seed.name },
      }));
    if (found === null) resourcesCreated += 1;
    const byKey = new Map<string, string>();
    for (const p of seed.permissions) {
      const existing = await tx.resourcePermission.findFirst({
        where: { resourceId: resource.id, key: p.key, deletedAt: null },
      });
      if (existing !== null) {
        byKey.set(p.key, existing.id);
        continue;
      }
      const created = await tx.resourcePermission.create({
        data: {
          tenantId,
          resourceId: resource.id,
          key: p.key,
          ...(p.description === null ? {} : { description: p.description }),
        },
      });
      byKey.set(p.key, created.id);
      permissionsAdded += 1;
    }
    for (const [roleName, keys] of Object.entries(seed.roles)) {
      const role =
        (await tx.role.findFirst({ where: { tenantId, name: roleName, deletedAt: null } })) ??
        (await tx.role.create({ data: { tenantId, name: roleName } }));
      for (const key of keys) {
        let permissionId = byKey.get(key);
        if (permissionId === undefined) {
          const row = await tx.resourcePermission.findFirst({
            where: { resourceId: resource.id, key, deletedAt: null },
          });
          if (row === null) continue;
          permissionId = row.id;
        }
        const link = await tx.roleResourcePermission.findFirst({
          where: { roleId: role.id, resourcePermissionId: permissionId },
        });
        if (link === null) {
          await tx.roleResourcePermission.create({
            data: { tenantId, roleId: role.id, resourcePermissionId: permissionId },
          });
          grantsAdded += 1;
        }
      }
    }
  }
  return { resourcesCreated, permissionsAdded, grantsAdded };
}
