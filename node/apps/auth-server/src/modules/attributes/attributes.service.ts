// Lectura y escritura validada de atributos extensibles (oleada 22). Patrón: fachada fina sobre las
// reglas puras (`attribute-rules.ts`) + las definiciones VIVAS del tenant. Todas las entidades
// (user, tenant, membership, client, role, resource) pasan por acá: ninguna escribe `attributes` sin
// validar contra la definición.
import { Injectable } from "@nestjs/common";
import type { AttributeDefinition, Prisma } from "@prisma/client";
import { PolicyViolationException } from "../../common/http/problem.exceptions";
import { PrismaService } from "../../core/prisma/prisma.service";
import {
  applyAttributes,
  maskPii,
  selfAttributes,
  toDef,
  visibleAttributes,
  type Actor,
  type AttributeDef,
  type AttributeEntity,
  type AttributeMap,
  type AttributeType,
} from "./attribute-rules";

export const ATTRIBUTES_INVALID = "ATTRIBUTES_INVALID";

/** Mapa validado → JSON de Prisma (valores planos o listas de textos: es JSON válido por construcción). */
export const toJson = (v: AttributeMap): Prisma.InputJsonObject => v;

/** Campo `editableBy: self` tal como lo ve la propia persona (sin reglas internas ni claims). */
export interface SelfFieldView {
  readonly key: string;
  readonly label: Readonly<Record<"es" | "en" | "pt", string>>;
  readonly type: AttributeType;
  readonly required: boolean;
  readonly options: readonly string[];
  readonly maxLength: number | null;
  readonly min: number | null;
  readonly max: number | null;
}

/** Definición de la base → regla pura (las columnas JSON se leen como datos, nunca se confía en su forma). */
export function rowToDef(r: AttributeDefinition): AttributeDef {
  const label = (typeof r.label === "object" && r.label !== null ? r.label : {}) as Record<
    string,
    unknown
  >;
  const claim = r.claim as { name?: unknown; scope?: unknown } | null;
  return toDef({
    entity: r.entity,
    key: r.key,
    label: {
      es: typeof label.es === "string" ? label.es : "",
      en: typeof label.en === "string" ? label.en : "",
      pt: typeof label.pt === "string" ? label.pt : "",
    },
    type: r.type,
    required: r.required,
    defaultValue: r.defaultValue ?? undefined,
    maxLength: r.maxLength ?? undefined,
    min: r.minValue ?? undefined,
    max: r.maxValue ?? undefined,
    pattern: r.pattern ?? undefined,
    options: r.options,
    editableBy: r.editableBy,
    pii: r.pii,
    claim:
      claim !== null && typeof claim.name === "string" && typeof claim.scope === "string"
        ? { name: claim.name, scope: claim.scope }
        : undefined,
  });
}

/** Definiciones de una entidad ya cargadas: validan, enmascaran y presentan sin más consultas. */
export class EntityAttributes {
  constructor(readonly defs: readonly AttributeDef[]) {}

  get empty(): boolean {
    return this.defs.length === 0;
  }

  /** Lo guardado visto por la API (solo claves declaradas y válidas). */
  view(stored: unknown): AttributeMap {
    return visibleAttributes(this.defs, stored);
  }

  /** Vista para quien no puede leer datos personales: los `pii` salen `***`. */
  viewMasked(stored: unknown): AttributeMap {
    return maskPii(this.defs, this.view(stored));
  }

  /** Campos que la persona puede editar y sus valores (autoservicio). */
  selfView(stored: unknown): { fields: readonly SelfFieldView[]; values: AttributeMap } {
    return {
      fields: this.defs
        .filter((d) => d.editableBy === "self")
        .map((d) => ({
          key: d.key,
          label: d.label,
          type: d.type,
          required: d.required,
          options: d.options,
          maxLength: d.maxLength,
          min: d.min,
          max: d.max,
        })),
      values: this.viewSelf(stored),
    };
  }

  /** Lo que ve la propia persona: solo lo `editableBy: self`. */
  viewSelf(stored: unknown): AttributeMap {
    return selfAttributes(this.defs, this.view(stored));
  }

  /** Aplica un parche (422 `ATTRIBUTES_INVALID` con razones por campo si algo no cumple). */
  apply(current: unknown, patch: unknown, actor: Actor, mode: "create" | "update"): AttributeMap {
    const r = applyAttributes(this.defs, current, patch, { actor, mode });
    if (!r.ok) throw new PolicyViolationException(ATTRIBUTES_INVALID, r.problems);
    return r.value;
  }

  /** Atributos iniciales de una entidad nueva (defaults + required) sin parche del llamador. */
  initial(patch: unknown, actor: Actor): AttributeMap {
    return this.apply({}, patch ?? {}, actor, "create");
  }
}

@Injectable()
export class AttributesService {
  constructor(private readonly prisma: PrismaService) {}

  /** Definiciones vivas del tenant para una entidad, ordenadas por `position` y clave. */
  async defs(tenantId: string, entity: AttributeEntity): Promise<readonly AttributeDef[]> {
    const rows = await this.prisma.attributeDefinition.findMany({
      where: { tenantId, entity, deletedAt: null },
    });
    return rows.sort((a, b) => a.position - b.position || a.key.localeCompare(b.key)).map(rowToDef);
  }

  async forEntity(tenantId: string, entity: AttributeEntity): Promise<EntityAttributes> {
    return new EntityAttributes(await this.defs(tenantId, entity));
  }
}
