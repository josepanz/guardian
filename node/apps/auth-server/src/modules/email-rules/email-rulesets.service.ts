// Administración de rulesets de email por tenant (oleada 15a): alta, listado con filtros, cambio de
// estado (kill switch `suspended`), cambio de modo (con `invertEffects`), copia, borrado lógico y
// restore. Patrón: servicio de aplicación — validación pura (`email-rule-input.ts`), cada cambio sube
// `version` (la clave de caché de los consumidores) y queda auditado. Todo acotado al tenant del
// administrador; lo ajeno es 404.
import { ConflictException, Injectable } from "@nestjs/common";
import type { EmailRuleset } from "@prisma/client";
import type { AdminPrincipal } from "../../common/auth/principal";
import { PolicyViolationException } from "../../common/http/problem.exceptions";
import { ClockService } from "../../core/crypto/clock.service";
import { PrismaService } from "../../core/prisma/prisma.service";
import {
  auditAdmin,
  decodeCursor,
  isUniqueViolation,
  type ListOptions,
  type Page,
  pageLimit,
  toPage,
} from "../admin/admin-support";
import { AuditService } from "../audit/audit.service";
import {
  analyzeIneffective,
  defaultDecision,
  type EmailAliasPolicy,
  type EmailRulesetMode,
  type IneffectiveRule,
} from "./email-rule-evaluator";
import { MAX_PRIORITY, MAX_RULES_PER_RULESET, RULESET_CODE } from "./email-rule-input";
import { type EmailRulesDb, findRuleset, liveRules, toRuleData } from "./email-rules-support";

export interface EmailRulesetView {
  readonly id: string;
  readonly code: string;
  readonly name: string;
  readonly description: string | null;
  readonly mode: EmailRulesetMode;
  /** `deny` rechaza los emails con `+etiqueta` (recomendado para altas); `allow` los deja pasar. */
  readonly aliasPolicy: EmailAliasPolicy;
  /** clientIds de los API Clients que pueden evaluar este ruleset; vacío = cualquiera del tenant. */
  readonly ownerClients: readonly string[];
  /** `active` | `suspended` | `deleted`. */
  readonly status: string;
  /** Sube en cada cambio del ruleset o de sus reglas. */
  readonly version: number;
  readonly ruleCount: number;
  readonly activeRuleCount: number;
  readonly deletedAt: string | null;
  readonly createdAt: string;
  readonly updatedAt: string;
  /** Solo en el detalle: reglas que no cambian ninguna decisión (ver `analyzeIneffective`). */
  readonly ineffective?: readonly IneffectiveRule[];
}

export interface CreateRulesetInput {
  readonly code: string;
  readonly name: string;
  readonly description?: string | null | undefined;
  readonly mode?: EmailRulesetMode | undefined;
  readonly aliasPolicy?: EmailAliasPolicy | undefined;
  readonly ownerClients?: readonly string[] | undefined;
}

export interface UpdateRulesetInput {
  readonly name?: string | undefined;
  readonly description?: string | null | undefined;
  readonly status?: "active" | "suspended" | undefined;
  readonly mode?: EmailRulesetMode | undefined;
  readonly aliasPolicy?: EmailAliasPolicy | undefined;
  /** Reemplaza la lista de dueños (`[]` la vacía). */
  readonly ownerClients?: readonly string[] | undefined;
  /** Con cambio de modo: conserva el resultado agregando un catch-all con el default anterior. */
  readonly invertEffects?: boolean | undefined;
}

export interface RulesetListOptions extends ListOptions {
  readonly q?: string | undefined;
  readonly status?: "active" | "suspended" | undefined;
  readonly mode?: EmailRulesetMode | undefined;
}

export interface CopyRulesetInput {
  readonly code: string;
  readonly name: string;
  readonly mode?: EmailRulesetMode | undefined;
}

const MAX_NAME = 120;
export const MAX_OWNER_CLIENTS = 20;
const CLIENT_ID = /^[A-Za-z0-9._~:-]{1,128}$/;
const MAX_DESCRIPTION = 500;

function validateBasics(code: string | undefined, name: string | undefined): void {
  const problems: string[] = [];
  if (code !== undefined && (code.length > 64 || !RULESET_CODE.test(code))) problems.push("code");
  if (name !== undefined && (name.trim().length < 1 || name.length > MAX_NAME)) {
    problems.push("name");
  }
  if (problems.length > 0) throw new PolicyViolationException("EMAIL_RULESET_INVALID", problems);
}

@Injectable()
export class EmailRulesetsService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly clock: ClockService,
    private readonly audit: AuditService,
  ) {}

  private view(
    r: EmailRuleset,
    counts: { total: number; active: number },
    ineffective?: readonly IneffectiveRule[],
  ): EmailRulesetView {
    return {
      id: r.publicId,
      code: r.code,
      name: r.name,
      description: r.description,
      mode: r.mode,
      aliasPolicy: r.aliasPolicy,
      ownerClients: r.ownerClients,
      status: r.deletedAt !== null ? "deleted" : r.status,
      version: r.version,
      ruleCount: counts.total,
      activeRuleCount: counts.active,
      deletedAt: r.deletedAt?.toISOString() ?? null,
      createdAt: r.createdAt.toISOString(),
      updatedAt: r.updatedAt.toISOString(),
      ...(ineffective === undefined ? {} : { ineffective }),
    };
  }

  /**
   * Lista de dueños validada: máx 20, sin repetidos y cada uno es el clientId de un API Client vivo del
   * mismo tenant (422 `ownerClients` si no; nunca se revela si existe en otro tenant).
   */
  private async checkOwners(
    tenantId: string,
    owners: readonly string[] | undefined,
  ): Promise<string[] | undefined> {
    if (owners === undefined) return undefined;
    const unique = [...new Set(owners)];
    if (unique.length > MAX_OWNER_CLIENTS || unique.some((o) => !CLIENT_ID.test(o))) {
      throw new PolicyViolationException("EMAIL_RULESET_INVALID", ["ownerClients"]);
    }
    if (unique.length === 0) return [];
    const found = await this.prisma.apiClient.findMany({
      where: { tenantId, clientId: { in: unique }, deletedAt: null },
      select: { clientId: true },
    });
    if (found.length !== unique.length) {
      throw new PolicyViolationException("EMAIL_RULESET_INVALID", ["ownerClients"]);
    }
    return unique;
  }

  async list(tenantId: string, opts: RulesetListOptions): Promise<Page<EmailRulesetView>> {
    const limit = pageLimit(opts.limit);
    const after = decodeCursor(opts.cursor);
    const q = opts.q?.trim().toLowerCase();
    const rows = await this.prisma.emailRuleset.findMany({
      where: {
        tenantId,
        ...(opts.includeDeleted === true ? {} : { deletedAt: null }),
        ...(opts.status === undefined ? {} : { status: opts.status }),
        ...(opts.mode === undefined ? {} : { mode: opts.mode }),
        ...(after === undefined ? {} : { id: { gt: after } }),
      },
      orderBy: { id: "asc" },
    });
    // Búsqueda por code o nombre en memoria (insensible a mayúsculas): el tenant tiene pocos rulesets.
    const filtered =
      q === undefined || q === ""
        ? rows
        : rows.filter((r) => r.code.includes(q) || r.name.toLowerCase().includes(q));
    const page = filtered.slice(0, limit + 1);
    const rules =
      page.length === 0
        ? []
        : await this.prisma.emailRule.findMany({
            where: { tenantId, rulesetId: { in: page.map((r) => r.id) }, deletedAt: null },
          });
    const count = (id: string): { total: number; active: number } => {
      const mine = rules.filter((r) => r.rulesetId === id);
      return { total: mine.length, active: mine.filter((r) => r.active).length };
    };
    const byId = new Map(page.map((r) => [r.id, count(r.id)]));
    return toPage(page, limit, (r) => this.view(r, byId.get(r.id) ?? { total: 0, active: 0 }));
  }

  async get(tenantId: string, code: string, deleted = false): Promise<EmailRulesetView> {
    const row = await findRuleset(this.prisma, tenantId, code, deleted);
    const rules = await liveRules(this.prisma, tenantId, row.id);
    return this.view(
      row,
      { total: rules.length, active: rules.filter((r) => r.active).length },
      analyzeIneffective(row.mode, rules.map(toRuleData)),
    );
  }

  async create(admin: AdminPrincipal, input: CreateRulesetInput): Promise<EmailRulesetView> {
    validateBasics(input.code, input.name);
    if ((input.description ?? "").length > MAX_DESCRIPTION) {
      throw new PolicyViolationException("EMAIL_RULESET_INVALID", ["description"]);
    }
    const owners = await this.checkOwners(admin.tenantId, input.ownerClients);
    const exists = await this.prisma.emailRuleset.findFirst({
      where: { tenantId: admin.tenantId, code: input.code, deletedAt: null },
    });
    if (exists !== null) throw new ConflictException();
    let row: EmailRuleset;
    try {
      row = await this.prisma.emailRuleset.create({
        data: {
          tenantId: admin.tenantId,
          code: input.code,
          name: input.name.trim(),
          description: input.description ?? null,
          mode: input.mode ?? "allowlist",
          aliasPolicy: input.aliasPolicy ?? "allow",
          ownerClients: owners ?? [],
        },
      });
    } catch (e) {
      if (isUniqueViolation(e)) throw new ConflictException();
      throw e;
    }
    await auditAdmin(this.audit, admin, "email-rulesets", "create", row.code);
    return this.view(row, { total: 0, active: 0 });
  }

  async update(
    admin: AdminPrincipal,
    code: string,
    input: UpdateRulesetInput,
  ): Promise<EmailRulesetView> {
    const current = await findRuleset(this.prisma, admin.tenantId, code);
    validateBasics(undefined, input.name);
    if ((input.description ?? "").length > MAX_DESCRIPTION) {
      throw new PolicyViolationException("EMAIL_RULESET_INVALID", ["description"]);
    }
    const owners = await this.checkOwners(admin.tenantId, input.ownerClients);
    const modeChange = input.mode !== undefined && input.mode !== current.mode;
    if (input.invertEffects === true && !modeChange) {
      throw new PolicyViolationException("EMAIL_RULESET_INVALID", ["invertEffects"]);
    }
    const verbs: string[] = [];
    const row = await this.prisma.$transaction(async (tx) => {
      if (modeChange && input.invertEffects === true) await this.addCatchAll(tx, admin, current);
      verbs.push(...this.verbs(current, input, modeChange));
      return tx.emailRuleset.update({
        where: { id: current.id },
        data: {
          ...(input.name === undefined ? {} : { name: input.name.trim() }),
          ...(input.description === undefined ? {} : { description: input.description }),
          ...(input.status === undefined ? {} : { status: input.status }),
          ...(input.aliasPolicy === undefined ? {} : { aliasPolicy: input.aliasPolicy }),
          ...(owners === undefined ? {} : { ownerClients: owners }),
          ...(modeChange ? { mode: input.mode } : {}),
          version: { increment: 1 },
        },
      });
    });
    for (const verb of verbs) await auditAdmin(this.audit, admin, "email-rulesets", verb, row.code);
    return this.get(admin.tenantId, row.code);
  }

  private verbs(current: EmailRuleset, input: UpdateRulesetInput, modeChange: boolean): string[] {
    const out: string[] = [];
    if (modeChange) out.push(input.invertEffects === true ? "update-mode-inverted" : "update-mode");
    if (input.status !== undefined && input.status !== current.status) {
      out.push(input.status === "suspended" ? "suspend" : "activate");
    }
    if (input.aliasPolicy !== undefined && input.aliasPolicy !== current.aliasPolicy) {
      out.push("update-alias-policy");
    }
    if (input.ownerClients !== undefined) out.push("update-owners");
    if (input.name !== undefined || input.description !== undefined) out.push("update");
    return out.length === 0 ? ["update"] : out;
  }

  /**
   * Cambio de modo que CONSERVA el resultado: las reglas no se tocan y se agrega un catch-all (glob
   * `*` sobre el email) con el efecto del default anterior, con la prioridad más baja, para que lo que
   * antes caía en el default siga resolviéndose igual. Rechaza (409) si ya existe un `*` vivo o si una
   * `allow` en la prioridad máxima quedaría detrás de un catch-all `deny` (deny gana el empate).
   */
  private async addCatchAll(
    tx: EmailRulesDb,
    admin: AdminPrincipal,
    current: EmailRuleset,
  ): Promise<void> {
    const rules = await liveRules(tx, admin.tenantId, current.id);
    const effect = defaultDecision(current.mode);
    const starExists = rules.some(
      (r) => r.target === "email" && r.operator === "glob" && r.pattern === "*",
    );
    const blocked =
      effect === "deny" && rules.some((r) => r.priority >= MAX_PRIORITY && r.effect === "allow");
    if (starExists || blocked || rules.length >= MAX_RULES_PER_RULESET) {
      throw new ConflictException();
    }
    await tx.emailRule.create({
      data: {
        tenantId: admin.tenantId,
        rulesetId: current.id,
        target: "email",
        operator: "glob",
        pattern: "*",
        effect,
        priority: MAX_PRIORITY,
        description: "catch-all",
      },
    });
  }

  async remove(admin: AdminPrincipal, code: string): Promise<void> {
    const current = await findRuleset(this.prisma, admin.tenantId, code);
    await this.prisma.emailRuleset.update({
      where: { id: current.id },
      data: { deletedAt: this.clock.nowDate(), version: { increment: 1 } },
    });
    await auditAdmin(this.audit, admin, "email-rulesets", "delete", current.code);
  }

  /** Restaura un ruleset borrado, como estaba (409 si su `code` ya lo ocupa otro vivo). */
  async restore(admin: AdminPrincipal, code: string): Promise<EmailRulesetView> {
    const current = await findRuleset(this.prisma, admin.tenantId, code, true);
    const clash = await this.prisma.emailRuleset.findFirst({
      where: { tenantId: admin.tenantId, code: current.code, deletedAt: null },
    });
    if (clash !== null) throw new ConflictException();
    await this.prisma.emailRuleset.update({
      where: { id: current.id },
      data: { deletedAt: null, version: { increment: 1 } },
    });
    await auditAdmin(this.audit, admin, "email-rulesets", "restore", current.code);
    return this.get(admin.tenantId, current.code);
  }

  async copy(
    admin: AdminPrincipal,
    code: string,
    input: CopyRulesetInput,
  ): Promise<EmailRulesetView> {
    validateBasics(input.code, input.name);
    const source = await findRuleset(this.prisma, admin.tenantId, code);
    const clash = await this.prisma.emailRuleset.findFirst({
      where: { tenantId: admin.tenantId, code: input.code, deletedAt: null },
    });
    if (clash !== null) throw new ConflictException();
    const rules = await liveRules(this.prisma, admin.tenantId, source.id);
    const created = await this.prisma.$transaction(async (tx) => {
      const target = await tx.emailRuleset.create({
        data: {
          tenantId: admin.tenantId,
          code: input.code,
          name: input.name.trim(),
          description: source.description,
          mode: input.mode ?? source.mode,
          aliasPolicy: source.aliasPolicy,
          ownerClients: source.ownerClients,
        },
      });
      if (rules.length > 0) {
        await tx.emailRule.createMany({
          data: rules.map((r) => ({
            tenantId: admin.tenantId,
            rulesetId: target.id,
            target: r.target,
            operator: r.operator,
            pattern: r.pattern,
            caseSensitive: r.caseSensitive,
            matchSubdomains: r.matchSubdomains,
            effect: r.effect,
            priority: r.priority,
            validFrom: r.validFrom,
            validUntil: r.validUntil,
            active: r.active,
            description: r.description,
            reason: r.reason,
          })),
        });
      }
      return target;
    });
    await auditAdmin(this.audit, admin, "email-rulesets", "copy", source.code);
    await auditAdmin(this.audit, admin, "email-rulesets", "create", created.code);
    return this.get(admin.tenantId, created.code);
  }
}
