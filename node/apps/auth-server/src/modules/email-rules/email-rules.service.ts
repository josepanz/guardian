// Administración de las reglas de un ruleset de email (oleada 15a): CRUD con borrado lógico y
// restore, "probar email" con traza (incluso con una regla borrador), validación de patrones,
// importación CSV / desde otro ruleset con vista previa (dry run) y exportación CSV. Patrón: servicio
// de aplicación sobre el núcleo puro; cada escritura sube la `version` del ruleset en la misma
// transacción y queda auditada. La importación es todo-o-nada: con errores no aplica nada.
import { ConflictException, Injectable } from "@nestjs/common";
import type { EmailRule } from "@prisma/client";
import type { AdminPrincipal } from "../../common/auth/principal";
import { PolicyViolationException } from "../../common/http/problem.exceptions";
import { ClockService } from "../../core/crypto/clock.service";
import { PrismaService } from "../../core/prisma/prisma.service";
import { auditAdmin, notFound, pageLimit } from "../admin/admin-support";
import { AuditService } from "../audit/audit.service";
import {
  analyzeIneffective,
  compareRules as compareData,
  evaluateEmail,
  type EmailEvaluation,
  type IneffectiveRule,
} from "./email-rule-evaluator";
import {
  checkRule,
  MAX_RULES_PER_RULESET,
  ruleKey,
  type NormalizedRule,
  type RuleInput,
} from "./email-rule-input";
import {
  CSV_COLUMNS,
  MAX_CSV_BYTES,
  readRuleTable,
  toCsv,
  type CsvRuleRow,
} from "./email-rules-csv";
import { findRuleset, liveRules, toRuleData } from "./email-rules-support";

export interface EmailRuleView {
  readonly id: string;
  readonly target: string;
  readonly operator: string;
  readonly pattern: string;
  readonly caseSensitive: boolean;
  readonly matchSubdomains: boolean;
  readonly effect: string;
  readonly priority: number;
  readonly validFrom: string | null;
  readonly validUntil: string | null;
  readonly active: boolean;
  readonly description: string | null;
  /** Motivo de la regla (por qué existe). */
  readonly reason: string | null;
  /** `active` | `inactive` | `scheduled` | `expired` | `deleted`. */
  readonly status: string;
  /** Reglas sin efecto (heurística de `analyzeIneffective`); `null` si decide algo. */
  readonly noEffect: { readonly reason: string; readonly shadowedBy?: string } | null;
  readonly deletedAt: string | null;
}

export interface RuleListOptions {
  readonly q?: string | undefined;
  readonly effect?: string | undefined;
  readonly target?: string | undefined;
  readonly operator?: string | undefined;
  readonly active?: boolean | undefined;
  readonly includeDeleted?: boolean | undefined;
  readonly limit?: number | undefined;
  readonly cursor?: string | undefined;
}

export interface RuleListPage {
  readonly items: readonly EmailRuleView[];
  readonly nextCursor: string | null;
  /** Total que cumple los filtros. */
  readonly total: number;
}

export type RuleUpdateInput = Partial<RuleInput>;

export interface TestInput {
  readonly email: string;
  readonly draftRule?: RuleInput | undefined;
}

export interface TestResult extends EmailEvaluation {
  /** El ruleset está suspendido: en producción la respuesta sería allow `ruleset-suspended`. */
  readonly suspended: boolean;
  readonly draft: boolean;
}

export interface ImportInput {
  readonly csv?: string | undefined;
  readonly fromRuleset?: string | undefined;
  readonly dryRun?: boolean | undefined;
}

export interface ImportPreviewRow {
  readonly line: number;
  readonly status: "create" | "duplicate" | "error";
  readonly target?: string;
  readonly operator?: string;
  readonly pattern?: string;
  readonly effect?: string;
  readonly problems?: readonly string[];
}

export interface ImportResult {
  readonly dryRun: boolean;
  readonly applied: boolean;
  readonly total: number;
  readonly toCreate: number;
  readonly duplicates: number;
  readonly errorCount: number;
  /** Primeras filas (tope `PREVIEW_ROWS`), con su estado. */
  readonly preview: readonly ImportPreviewRow[];
}

const PREVIEW_ROWS = 200;
const OFFSET = /^o[0-9]{1,6}$/;

function ruleStatus(r: EmailRule, now: Date): string {
  if (r.deletedAt !== null) return "deleted";
  if (!r.active) return "inactive";
  if (r.validFrom !== null && now < r.validFrom) return "scheduled";
  if (r.validUntil !== null && now >= r.validUntil) return "expired";
  return "active";
}

const bool = (v: string | undefined, fallback: boolean): boolean | undefined => {
  if (v === undefined || v.trim() === "") return fallback;
  const t = v.trim().toLowerCase();
  return t === "true" || t === "1" ? true : t === "false" || t === "0" ? false : undefined;
};

function date(v: string | undefined): Date | null | undefined {
  if (v === undefined || v.trim() === "") return null;
  if (!/^\d{4}-\d{2}-\d{2}([T ][0-9:.]+(Z|[+-]\d{2}:?\d{2})?)?$/.test(v.trim())) return undefined;
  const d = new Date(v.trim());
  return Number.isNaN(d.getTime()) ? undefined : d;
}

/** Fila CSV -> entrada de regla; los campos mal formados se reportan por nombre (sin el valor). */
function rowToInput(row: CsvRuleRow): { input?: RuleInput; problems: string[] } {
  const c = row.cells;
  const problems: string[] = [];
  if (row.tooWide) problems.push("columns");
  const caseSensitive = bool(c.caseSensitive, false);
  const matchSubdomains = bool(c.matchSubdomains, false);
  const active = bool(c.active, true);
  const validFrom = date(c.validFrom);
  const validUntil = date(c.validUntil);
  const prioText = c.priority?.trim() ?? "";
  const priority =
    prioText === "" ? undefined : /^\d{1,6}$/.test(prioText) ? Number(prioText) : NaN;
  if (caseSensitive === undefined) problems.push("caseSensitive");
  if (matchSubdomains === undefined) problems.push("matchSubdomains");
  if (active === undefined) problems.push("active");
  if (validFrom === undefined) problems.push("validFrom");
  if (validUntil === undefined) problems.push("validUntil");
  if (priority !== undefined && Number.isNaN(priority)) problems.push("priority");
  if (problems.length > 0) return { problems };
  return {
    problems,
    input: {
      target: (c.target ?? "").trim().toLowerCase(),
      operator: (c.operator ?? "").trim().toLowerCase(),
      pattern: c.pattern ?? "",
      effect: (c.effect ?? "").trim().toLowerCase(),
      caseSensitive,
      matchSubdomains,
      priority,
      validFrom,
      validUntil,
      active,
      description: c.description === undefined || c.description === "" ? null : c.description,
      reason: c.reason === undefined || c.reason === "" ? null : c.reason,
    },
  };
}

@Injectable()
export class EmailRulesService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly clock: ClockService,
    private readonly audit: AuditService,
  ) {}

  private view(
    r: EmailRule,
    now: Date,
    ineffective: ReadonlyMap<string, IneffectiveRule>,
  ): EmailRuleView {
    const no = ineffective.get(r.publicId);
    return {
      id: r.publicId,
      target: r.target,
      operator: r.operator,
      pattern: r.pattern,
      caseSensitive: r.caseSensitive,
      matchSubdomains: r.matchSubdomains,
      effect: r.effect,
      priority: r.priority,
      validFrom: r.validFrom?.toISOString() ?? null,
      validUntil: r.validUntil?.toISOString() ?? null,
      active: r.active,
      description: r.description,
      reason: r.reason,
      status: ruleStatus(r, now),
      noEffect:
        no === undefined
          ? null
          : {
              reason: no.reason,
              ...(no.shadowedBy === undefined ? {} : { shadowedBy: no.shadowedBy }),
            },
      deletedAt: r.deletedAt?.toISOString() ?? null,
    };
  }

  private async one(
    tenantId: string,
    rulesetId: string,
    publicId: string,
    deleted = false,
  ): Promise<EmailRule> {
    const row = await this.prisma.emailRule.findFirst({
      where: {
        publicId: publicId.slice(0, 64),
        rulesetId,
        tenantId,
        ...(deleted ? {} : { deletedAt: null }),
      },
    });
    return row ?? notFound();
  }

  async list(tenantId: string, code: string, opts: RuleListOptions): Promise<RuleListPage> {
    const ruleset = await findRuleset(this.prisma, tenantId, code);
    const rows = await this.prisma.emailRule.findMany({
      where: {
        tenantId,
        rulesetId: ruleset.id,
        ...(opts.includeDeleted === true ? {} : { deletedAt: null }),
      },
    });
    const live = rows.filter((r) => r.deletedAt === null).map(toRuleData);
    const ineffective = new Map(
      analyzeIneffective(ruleset.mode, live).map((i) => [i.ruleId, i] as const),
    );
    const q = opts.q?.trim().toLowerCase();
    const now = this.clock.nowDate();
    const order = new Map([...live].sort(compareData).map((d, i) => [d.id, i] as const));
    const filtered = rows
      .filter(
        (r) =>
          (q === undefined ||
            q === "" ||
            r.pattern.toLowerCase().includes(q) ||
            (r.description ?? "").toLowerCase().includes(q)) &&
          (opts.effect === undefined || r.effect === opts.effect) &&
          (opts.target === undefined || r.target === opts.target) &&
          (opts.operator === undefined || r.operator === opts.operator) &&
          (opts.active === undefined || r.active === opts.active),
      )
      // Orden de evaluación (lo borrado, al final por fecha de alta).
      .sort(
        (a, b) =>
          (order.get(a.publicId) ?? Number.MAX_SAFE_INTEGER) -
            (order.get(b.publicId) ?? Number.MAX_SAFE_INTEGER) || (a.id < b.id ? -1 : 1),
      );
    const limit = pageLimit(opts.limit);
    const start =
      opts.cursor !== undefined && OFFSET.test(opts.cursor) ? Number(opts.cursor.slice(1)) : 0;
    const items = filtered.slice(start, start + limit).map((r) => this.view(r, now, ineffective));
    return {
      items,
      nextCursor: start + limit < filtered.length ? `o${String(start + limit)}` : null,
      total: filtered.length,
    };
  }

  private invalid(problems: readonly string[]): never {
    throw new PolicyViolationException("EMAIL_RULE_INVALID", problems);
  }

  private async bump(tx: Pick<PrismaService, "emailRuleset">, rulesetId: string): Promise<void> {
    await tx.emailRuleset.update({ where: { id: rulesetId }, data: { version: { increment: 1 } } });
  }

  private async assertUnique(
    tenantId: string,
    rulesetId: string,
    rule: NormalizedRule,
    exceptId?: string,
  ): Promise<void> {
    const same = (await liveRules(this.prisma, tenantId, rulesetId)).some(
      (r) => r.id !== exceptId && ruleKey(r) === ruleKey(rule),
    );
    if (same) throw new ConflictException();
  }

  async create(admin: AdminPrincipal, code: string, input: RuleInput): Promise<EmailRuleView> {
    const ruleset = await findRuleset(this.prisma, admin.tenantId, code);
    const checked = checkRule(input);
    if (!checked.ok) return this.invalid(checked.problems);
    const live = await liveRules(this.prisma, admin.tenantId, ruleset.id);
    if (live.length >= MAX_RULES_PER_RULESET) return this.invalid(["limit"]);
    if (live.some((r) => ruleKey(r) === ruleKey(checked.rule))) throw new ConflictException();
    const row = await this.prisma.$transaction(async (tx) => {
      const created = await tx.emailRule.create({
        data: { tenantId: admin.tenantId, rulesetId: ruleset.id, ...checked.rule },
      });
      await this.bump(tx, ruleset.id);
      return created;
    });
    await auditAdmin(this.audit, admin, "email-rules", "create", ruleset.code);
    return this.view(row, this.clock.nowDate(), new Map());
  }

  async update(
    admin: AdminPrincipal,
    code: string,
    ruleId: string,
    input: RuleUpdateInput,
  ): Promise<EmailRuleView> {
    const ruleset = await findRuleset(this.prisma, admin.tenantId, code);
    const current = await this.one(admin.tenantId, ruleset.id, ruleId);
    const checked = checkRule({
      target: input.target ?? current.target,
      operator: input.operator ?? current.operator,
      pattern: input.pattern ?? current.pattern,
      effect: input.effect ?? current.effect,
      caseSensitive: input.caseSensitive ?? current.caseSensitive,
      matchSubdomains: input.matchSubdomains ?? current.matchSubdomains,
      priority: input.priority ?? current.priority,
      validFrom: input.validFrom === undefined ? current.validFrom : input.validFrom,
      validUntil: input.validUntil === undefined ? current.validUntil : input.validUntil,
      active: input.active ?? current.active,
      description: input.description === undefined ? current.description : input.description,
      reason: input.reason === undefined ? current.reason : input.reason,
    });
    if (!checked.ok) return this.invalid(checked.problems);
    await this.assertUnique(admin.tenantId, ruleset.id, checked.rule, current.id);
    const row = await this.prisma.$transaction(async (tx) => {
      const updated = await tx.emailRule.update({ where: { id: current.id }, data: checked.rule });
      await this.bump(tx, ruleset.id);
      return updated;
    });
    await auditAdmin(this.audit, admin, "email-rules", "update", ruleset.code);
    return this.view(row, this.clock.nowDate(), new Map());
  }

  async remove(admin: AdminPrincipal, code: string, ruleId: string): Promise<void> {
    const ruleset = await findRuleset(this.prisma, admin.tenantId, code);
    const current = await this.one(admin.tenantId, ruleset.id, ruleId);
    await this.prisma.$transaction(async (tx) => {
      await tx.emailRule.update({
        where: { id: current.id },
        data: { active: false, deletedAt: this.clock.nowDate() },
      });
      await this.bump(tx, ruleset.id);
    });
    await auditAdmin(this.audit, admin, "email-rules", "delete", ruleset.code);
  }

  /** Restaura una regla borrada: vuelve inactiva (se activa a propósito). */
  async restore(admin: AdminPrincipal, code: string, ruleId: string): Promise<EmailRuleView> {
    const ruleset = await findRuleset(this.prisma, admin.tenantId, code);
    const current = await this.one(admin.tenantId, ruleset.id, ruleId, true);
    if (current.deletedAt === null) throw new ConflictException();
    const live = await liveRules(this.prisma, admin.tenantId, ruleset.id);
    if (live.length >= MAX_RULES_PER_RULESET) return this.invalid(["limit"]);
    if (live.some((r) => ruleKey(r) === ruleKey(current))) throw new ConflictException();
    const row = await this.prisma.$transaction(async (tx) => {
      const updated = await tx.emailRule.update({
        where: { id: current.id },
        data: { active: false, deletedAt: null },
      });
      await this.bump(tx, ruleset.id);
      return updated;
    });
    await auditAdmin(this.audit, admin, "email-rules", "restore", ruleset.code);
    return this.view(row, this.clock.nowDate(), new Map());
  }

  // ------------------------------------------------------------ probar y validar

  async test(tenantId: string, code: string, input: TestInput): Promise<TestResult> {
    const ruleset = await findRuleset(this.prisma, tenantId, code);
    const data = (await liveRules(this.prisma, tenantId, ruleset.id)).map(toRuleData);
    let draft = false;
    if (input.draftRule !== undefined) {
      const checked = checkRule(input.draftRule);
      if (!checked.ok) return this.invalid(checked.problems.map((p) => `draft.${p}`));
      draft = true;
      data.push({ id: "draft", sortKey: "~draft", ...checked.rule });
    }
    const result = evaluateEmail(data, input.email, {
      mode: ruleset.mode,
      aliasPolicy: ruleset.aliasPolicy,
      version: ruleset.version,
      now: this.clock.nowDate(),
      trace: true,
    });
    return {
      ...result,
      suspended: ruleset.status === "suspended",
      draft,
    };
  }

  /** Valida un patrón sin guardarlo: devuelve el patrón normalizado o los problemas. */
  validatePattern(input: RuleInput): {
    valid: boolean;
    problems: readonly string[];
    normalized?: { target: string; operator: string; pattern: string };
  } {
    const checked = checkRule(input);
    if (!checked.ok) return { valid: false, problems: checked.problems };
    const { target, operator, pattern } = checked.rule;
    return { valid: true, problems: [], normalized: { target, operator, pattern } };
  }

  // ------------------------------------------------------------ importar y exportar

  async import(admin: AdminPrincipal, code: string, input: ImportInput): Promise<ImportResult> {
    const ruleset = await findRuleset(this.prisma, admin.tenantId, code);
    if ((input.csv === undefined) === (input.fromRuleset === undefined)) {
      return this.invalid(["source"]);
    }
    const dryRun = input.dryRun ?? false;
    const existing = await liveRules(this.prisma, admin.tenantId, ruleset.id);
    const seen = new Set(existing.map(ruleKey));

    const candidates: { line: number; input?: RuleInput; problems: string[] }[] = [];
    if (input.csv !== undefined) {
      if (Buffer.byteLength(input.csv, "utf8") > MAX_CSV_BYTES) return this.invalid(["too_large"]);
      const table = readRuleTable(input.csv);
      if (!table.ok) return this.invalid([table.problem]);
      for (const row of table.rows) candidates.push({ line: row.line, ...rowToInput(row) });
    } else {
      const source = await findRuleset(this.prisma, admin.tenantId, input.fromRuleset ?? "");
      const rows = await liveRules(this.prisma, admin.tenantId, source.id);
      rows.forEach((r, i) => {
        candidates.push({
          line: i + 1,
          problems: [],
          input: {
            target: r.target,
            operator: r.operator,
            pattern: r.pattern,
            effect: r.effect,
            caseSensitive: r.caseSensitive,
            matchSubdomains: r.matchSubdomains,
            priority: r.priority,
            validFrom: r.validFrom,
            validUntil: r.validUntil,
            active: r.active,
            description: r.description,
            reason: r.reason,
          },
        });
      });
    }

    const preview: ImportPreviewRow[] = [];
    const toCreate: NormalizedRule[] = [];
    let duplicates = 0;
    let errorCount = 0;
    const keep = (row: ImportPreviewRow): void => {
      if (preview.length < PREVIEW_ROWS) preview.push(row);
    };
    for (const cand of candidates) {
      const checked = cand.input === undefined ? undefined : checkRule(cand.input);
      if (checked?.ok !== true) {
        errorCount += 1;
        keep({
          line: cand.line,
          status: "error",
          problems: checked === undefined ? cand.problems : checked.problems,
        });
        continue;
      }
      const rule = checked.rule;
      const brief = {
        line: cand.line,
        target: rule.target,
        operator: rule.operator,
        pattern: rule.pattern,
        effect: rule.effect,
      };
      if (seen.has(ruleKey(rule))) {
        duplicates += 1;
        keep({ ...brief, status: "duplicate" });
      } else if (existing.length + toCreate.length >= MAX_RULES_PER_RULESET) {
        errorCount += 1;
        keep({ ...brief, status: "error", problems: ["limit"] });
      } else {
        seen.add(ruleKey(rule));
        toCreate.push(rule);
        keep({ ...brief, status: "create" });
      }
    }
    const base = {
      dryRun,
      total: candidates.length,
      toCreate: toCreate.length,
      duplicates,
      errorCount,
      preview,
    };
    if (dryRun) return { ...base, applied: false };
    if (errorCount > 0) return this.invalid(["errors"]);
    if (toCreate.length > 0) {
      await this.prisma.$transaction(async (tx) => {
        await tx.emailRule.createMany({
          data: toCreate.map((r) => ({ tenantId: admin.tenantId, rulesetId: ruleset.id, ...r })),
        });
        await this.bump(tx, ruleset.id);
      });
    }
    await this.audit.recordSafe({
      scope: `tenant:${admin.tenantPublicId}`,
      tenantId: admin.tenantId,
      actor: `user:${admin.userPublicId}`,
      action: "admin.email-rules.import",
      resource: `email-rules:${ruleset.code}`,
      outcome: "success",
      detail: { resourceId: ruleset.code, created: toCreate.length, skipped: duplicates },
    });
    return { ...base, applied: true };
  }

  /** CSV de las reglas vivas, en orden de evaluación, con protección contra inyección de fórmulas. */
  async export(tenantId: string, code: string): Promise<{ filename: string; csv: string }> {
    const ruleset = await findRuleset(this.prisma, tenantId, code);
    const rows = await liveRules(this.prisma, tenantId, ruleset.id);
    const order = new Map(
      [...rows.map(toRuleData)].sort(compareData).map((d, i) => [d.id, i] as const),
    );
    rows.sort((a, b) => (order.get(a.publicId) ?? 0) - (order.get(b.publicId) ?? 0));
    const csv = toCsv([
      [...CSV_COLUMNS],
      ...rows.map((r) => [
        r.target,
        r.operator,
        r.pattern,
        r.effect,
        r.priority,
        r.caseSensitive,
        r.matchSubdomains,
        r.validFrom?.toISOString(),
        r.validUntil?.toISOString(),
        r.active,
        r.description,
        r.reason,
      ]),
    ]);
    return { filename: `email-rules-${ruleset.code}.csv`, csv };
  }
}
