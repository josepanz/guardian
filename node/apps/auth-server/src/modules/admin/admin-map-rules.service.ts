// Administración de las reglas `map` de una fuente de identidad: atributo del usuario externo ->
// rol del tenant o claim. Patrón: servicio de aplicación con validación pura (`jit/map-rules.ts`),
// borrado lógico y restore. Reglas de seguridad (ver la cabecera de `map-rules.ts`): allowlist de
// claims, ningún claim reservado, nunca un rol privilegiado o de sistema, regex con RE2. Una fuente
// `internal` no tiene atributos externos, así que no admite reglas. Cada cambio queda auditado y
// toma efecto en el login siguiente de cada usuario (resincronización).
import { ConflictException, Inject, Injectable } from "@nestjs/common";
import type { IdentitySource, IdentitySourceMapRule } from "@prisma/client";
import type { AdminPrincipal } from "../../common/auth/principal";
import { PolicyViolationException } from "../../common/http/problem.exceptions";
import { APP_CONFIG, type AppConfig } from "../../core/config";
import { ClockService } from "../../core/crypto/clock.service";
import { PrismaService } from "../../core/prisma/prisma.service";
import { AuditService } from "../audit/audit.service";
import { attributeFromCsv, valueProblem } from "../attributes/attribute-rules";
import { AttributesService } from "../attributes/attributes.service";
import { mapRuleProblems, type MapAction } from "../jit/map-rules";
import type { RuleOperator } from "../jit/rule-matcher";
import {
  auditAdmin,
  decodeCursor,
  enabledPatch,
  type ListOptions,
  notFound,
  type Page,
  pageLimit,
  toggleStatus,
  toPage,
} from "./admin-support";

export interface MapRuleView {
  readonly id: string;
  readonly attribute: string;
  readonly operator: string;
  readonly pattern: string;
  readonly action: string;
  /** `assign_role`: id público del rol; `add_claim`: nombre del claim. */
  readonly target: string;
  readonly claimValue: string | null;
  readonly priority: number;
  readonly enabled: boolean;
  /** `active` | `disabled` | `deleted`. */
  readonly status: string;
  readonly deletedAt: string | null;
}

export interface CreateMapRuleInput {
  readonly attribute: string;
  readonly operator: RuleOperator;
  readonly pattern: string;
  readonly action: MapAction;
  readonly target: string;
  readonly claimValue?: string | undefined;
  readonly priority?: number | undefined;
  readonly enabled?: boolean | undefined;
}

export type UpdateMapRuleInput = Partial<CreateMapRuleInput> & {
  readonly status?: "active" | "disabled" | undefined;
};

const view = (r: IdentitySourceMapRule): MapRuleView => ({
  id: r.publicId,
  attribute: r.attribute,
  operator: r.operator,
  pattern: r.pattern,
  action: r.action,
  target: r.target,
  claimValue: r.claimValue,
  priority: r.priority,
  enabled: r.enabled,
  status: toggleStatus(r.enabled, r.deletedAt),
  deletedAt: r.deletedAt?.toISOString() ?? null,
});

@Injectable()
export class AdminMapRulesService {
  constructor(
    @Inject(APP_CONFIG) private readonly config: AppConfig,
    private readonly prisma: PrismaService,
    private readonly clock: ClockService,
    private readonly audit: AuditService,
    private readonly attributes: AttributesService,
  ) {}

  private async source(tenantId: string, publicId: string): Promise<IdentitySource> {
    const row = await this.prisma.identitySource.findFirst({
      where: { tenantId, publicId: publicId.slice(0, 64), deletedAt: null },
    });
    return row ?? notFound();
  }

  private async rule(
    tenantId: string,
    source: IdentitySource,
    publicId: string,
    deleted = false,
  ): Promise<IdentitySourceMapRule> {
    const row = await this.prisma.identitySourceMapRule.findFirst({
      where: {
        publicId: publicId.slice(0, 64),
        identitySourceId: source.id,
        tenantId,
        ...(deleted ? {} : { deletedAt: null }),
      },
    });
    return row ?? notFound();
  }

  private async assertValid(
    tenantId: string,
    source: IdentitySource,
    r: Pick<CreateMapRuleInput, "attribute" | "operator" | "pattern" | "action" | "target">,
    claimValue: string | null,
  ): Promise<void> {
    const problems = mapRuleProblems({ ...r, claimValue }, this.config.mapping.allowedClaims);
    if (source.kind === "internal") problems.push("source.kind");
    if (r.action === "assign_role" && problems.every((p) => !p.startsWith("target"))) {
      const role = await this.prisma.role.findFirst({
        where: { tenantId, publicId: r.target.slice(0, 64), deletedAt: null },
      });
      // El rol debe existir en el tenant y no ser privilegiado ni de sistema.
      if (role === null || role.system || role.privileged) problems.push("target.role");
    }
    if (r.action === "set_attribute" && problems.length === 0) {
      // Debe existir la definición `user` y el valor tener sentido para su tipo (validado al guardarla).
      const def = (await this.attributes.defs(tenantId, "user")).find((d) => d.key === r.target);
      if (def === undefined) problems.push("target.attributeUndefined");
      else if (def.type === "enum" || def.type === "date" || def.type === "string") {
        if (valueProblem(def, claimValue) !== null) problems.push("claimValue");
      } else if (valueProblem(def, attributeFromCsv(def, claimValue ?? "")) !== null) {
        problems.push("claimValue");
      }
    }
    if (problems.length > 0) throw new PolicyViolationException("MAP_RULE_INVALID", problems);
  }

  async list(tenantId: string, sourceId: string, opts: ListOptions): Promise<Page<MapRuleView>> {
    const source = await this.source(tenantId, sourceId);
    const limit = pageLimit(opts.limit);
    const after = decodeCursor(opts.cursor);
    const rows = await this.prisma.identitySourceMapRule.findMany({
      where: {
        identitySourceId: source.id,
        tenantId,
        ...(opts.includeDeleted === true ? {} : { deletedAt: null }),
        ...(after === undefined ? {} : { id: { gt: after } }),
      },
      orderBy: { id: "asc" },
      take: limit + 1,
    });
    return toPage(rows, limit, view);
  }

  async create(
    admin: AdminPrincipal,
    sourceId: string,
    input: CreateMapRuleInput,
  ): Promise<MapRuleView> {
    const source = await this.source(admin.tenantId, sourceId);
    const claimValue = input.claimValue ?? null;
    await this.assertValid(admin.tenantId, source, input, claimValue);
    const row = await this.prisma.identitySourceMapRule.create({
      data: {
        tenantId: admin.tenantId,
        identitySourceId: source.id,
        attribute: input.attribute,
        operator: input.operator,
        pattern: input.pattern,
        action: input.action,
        target: input.target,
        claimValue,
        priority: input.priority ?? 100,
        enabled: input.enabled ?? true,
      },
    });
    await auditAdmin(this.audit, admin, "identity-sources", "map-rules.create", source.publicId);
    return view(row);
  }

  async update(
    admin: AdminPrincipal,
    sourceId: string,
    ruleId: string,
    input: UpdateMapRuleInput,
  ): Promise<MapRuleView> {
    const source = await this.source(admin.tenantId, sourceId);
    const current = await this.rule(admin.tenantId, source, ruleId);
    const merged = {
      attribute: input.attribute ?? current.attribute,
      operator: input.operator ?? current.operator,
      pattern: input.pattern ?? current.pattern,
      action: input.action ?? current.action,
      target: input.target ?? current.target,
    };
    const claimValue =
      merged.action !== "assign_role" ? (input.claimValue ?? current.claimValue) : null;
    await this.assertValid(admin.tenantId, source, merged, claimValue);
    const row = await this.prisma.identitySourceMapRule.update({
      where: { id: current.id },
      data: {
        ...merged,
        claimValue,
        ...(input.priority === undefined ? {} : { priority: input.priority }),
        ...enabledPatch(input),
      },
    });
    await auditAdmin(this.audit, admin, "identity-sources", "map-rules.update", source.publicId);
    return view(row);
  }

  async remove(admin: AdminPrincipal, sourceId: string, ruleId: string): Promise<void> {
    const source = await this.source(admin.tenantId, sourceId);
    const current = await this.rule(admin.tenantId, source, ruleId);
    await this.prisma.identitySourceMapRule.update({
      where: { id: current.id },
      data: { enabled: false, deletedAt: this.clock.nowDate() },
    });
    await auditAdmin(this.audit, admin, "identity-sources", "map-rules.delete", source.publicId);
  }

  /** Restaura una regla borrada: vuelve inhabilitada (se activa a propósito). */
  async restore(admin: AdminPrincipal, sourceId: string, ruleId: string): Promise<MapRuleView> {
    const source = await this.source(admin.tenantId, sourceId);
    const current = await this.rule(admin.tenantId, source, ruleId, true);
    if (current.deletedAt === null) throw new ConflictException();
    const row = await this.prisma.identitySourceMapRule.update({
      where: { id: current.id },
      data: { enabled: false, deletedAt: null },
    });
    await auditAdmin(this.audit, admin, "identity-sources", "map-rules.restore", source.publicId);
    return view(row);
  }
}
