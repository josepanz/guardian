// Modelos de la API de reglas de email (oleada 15a) y sus parsers. Reflejan las vistas del
// auth-server: ids públicos, sin material sensible. Los textos que vienen del servidor (patrones,
// descripciones) se muestran siempre como texto.
import {
  arrayOf,
  bool,
  num,
  obj,
  record,
  str,
  strOrNull,
  strings,
  withDefault,
  type Parser,
} from "./parse";

export type EmailMode = "allowlist" | "denylist";
export type AliasPolicy = "allow" | "deny";

export interface IneffectiveRule {
  readonly ruleId: string;
  readonly reason: string;
}
const ineffectiveRule: Parser<IneffectiveRule> = obj<IneffectiveRule>({
  ruleId: str,
  reason: str,
});

export interface EmailRuleset {
  readonly id: string;
  readonly code: string;
  readonly name: string;
  readonly description: string | null;
  readonly mode: EmailMode;
  /** `deny` rechaza los emails con `+etiqueta`; `allow` (default) los deja pasar. */
  readonly aliasPolicy: AliasPolicy;
  /** clientIds de los API Clients dueños; vacío = cualquier cliente del tenant con el scope. */
  readonly ownerClients: readonly string[];
  /** `active` | `suspended` | `deleted`. */
  readonly status: string;
  readonly version: number;
  readonly ruleCount: number;
  readonly activeRuleCount: number;
  readonly deletedAt: string | null;
  readonly ineffective: readonly IneffectiveRule[];
}
const mode: Parser<EmailMode> = (v) => (v === "allowlist" || v === "denylist" ? v : undefined);
const aliasPolicy: Parser<AliasPolicy> = (v) => (v === "allow" || v === "deny" ? v : undefined);
export const emailRuleset: Parser<EmailRuleset> = obj<EmailRuleset>({
  id: str,
  code: str,
  name: str,
  description: withDefault(strOrNull, null),
  mode,
  aliasPolicy: withDefault(aliasPolicy, "allow"),
  ownerClients: withDefault(strings, []),
  status: str,
  version: num,
  ruleCount: withDefault(num, 0),
  activeRuleCount: withDefault(num, 0),
  deletedAt: withDefault(strOrNull, null),
  ineffective: withDefault(arrayOf(ineffectiveRule), []),
});

export interface EmailRule {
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
  readonly status: string;
  /** Motivo por el que la regla no cambia ninguna decisión; `null` si decide algo. */
  readonly noEffect: string | null;
  readonly deletedAt: string | null;
}
const noEffect: Parser<string | null> = (v) => {
  if (v === null || v === undefined) return null;
  return str(record(v)?.reason);
};
export const emailRule: Parser<EmailRule> = obj<EmailRule>({
  id: str,
  target: str,
  operator: str,
  pattern: str,
  caseSensitive: withDefault(bool, false),
  matchSubdomains: withDefault(bool, false),
  effect: str,
  priority: num,
  validFrom: withDefault(strOrNull, null),
  validUntil: withDefault(strOrNull, null),
  active: bool,
  description: withDefault(strOrNull, null),
  reason: withDefault(strOrNull, null),
  status: str,
  noEffect,
  deletedAt: withDefault(strOrNull, null),
});

export interface TraceEntry {
  readonly ruleId: string;
  readonly priority: number;
  readonly effect: string;
  readonly status: string;
  readonly reason: string | null;
}
export interface EmailTestResult {
  readonly decision: string;
  readonly reason: string;
  /** Mecanismo que decidió (`alias-policy`, `rule`, `default`, `malformed`, `ruleset-suspended`). */
  readonly matchedBy: string | null;
  readonly canonicalEmail: string | null;
  readonly ruleId: string | null;
  readonly version: number;
  readonly normalizedEmail: string | null;
  readonly suspended: boolean;
  readonly draft: boolean;
  readonly trace: readonly TraceEntry[];
}
const traceEntry: Parser<TraceEntry> = obj<TraceEntry>({
  ruleId: str,
  priority: num,
  effect: str,
  status: str,
  reason: withDefault(strOrNull, null),
});
export const emailTestResult: Parser<EmailTestResult> = obj<EmailTestResult>({
  decision: str,
  reason: str,
  matchedBy: withDefault(strOrNull, null),
  canonicalEmail: withDefault(strOrNull, null),
  ruleId: withDefault(strOrNull, null),
  version: num,
  normalizedEmail: withDefault(strOrNull, null),
  suspended: withDefault(bool, false),
  draft: withDefault(bool, false),
  trace: withDefault(arrayOf(traceEntry), []),
});

export interface ImportRow {
  readonly line: number;
  readonly status: string;
  readonly pattern: string | null;
  readonly problems: readonly string[];
}
const importRow: Parser<ImportRow> = obj<ImportRow>({
  line: num,
  status: str,
  pattern: withDefault(strOrNull, null),
  problems: withDefault(strings, []),
});
export interface ImportResult {
  readonly dryRun: boolean;
  readonly applied: boolean;
  readonly total: number;
  readonly toCreate: number;
  readonly duplicates: number;
  readonly errorCount: number;
  readonly preview: readonly ImportRow[];
}
export const importResult: Parser<ImportResult> = obj<ImportResult>({
  dryRun: bool,
  applied: bool,
  total: num,
  toCreate: num,
  duplicates: num,
  errorCount: num,
  preview: withDefault(arrayOf(importRow), []),
});

export interface PatternCheck {
  readonly valid: boolean;
  readonly problems: readonly string[];
  readonly pattern: string | null;
}
export const patternCheck: Parser<PatternCheck> = (v) => {
  const r = record(v);
  if (r === undefined) return undefined;
  const valid = bool(r.valid);
  if (valid === undefined) return undefined;
  return {
    valid,
    problems: strings(r.problems) ?? [],
    pattern: str(record(r.normalized)?.pattern) ?? null,
  };
};

export type FlowMode = "off" | "shadow" | "enforce";
export interface EmailFlow {
  readonly ruleset: string;
  readonly mode: FlowMode;
}
/** Uso de las reglas en los flujos propios de guardian (`settings.emailRules` del tenant). */
export interface EmailFlows {
  readonly register: EmailFlow | null;
  readonly adminCreate: EmailFlow | null;
}
const flowMode: Parser<FlowMode> = (v) =>
  v === "off" || v === "shadow" || v === "enforce" ? v : undefined;
const flow = (v: unknown): EmailFlow | null => {
  const r = record(v);
  const ruleset = str(r?.ruleset);
  const m = flowMode(r?.mode);
  return ruleset === undefined || m === undefined ? null : { ruleset, mode: m };
};
export const emailFlows: Parser<EmailFlows> = (v) => {
  const r = record(v);
  if (r === undefined) return undefined;
  return { register: flow(r.register), adminCreate: flow(r.adminCreate) };
};
