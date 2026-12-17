// Borrador de una regla de email en el formulario: estado de entrada (texto) y su conversión al
// cuerpo de la API. Patrón: helpers puros — la validación real es del servidor.
import type { EmailRule } from "../api/email-rules-models";

export interface RuleDraft {
  readonly target: string;
  readonly operator: string;
  readonly pattern: string;
  readonly effect: string;
  readonly priority: string;
  readonly caseSensitive: boolean;
  readonly matchSubdomains: boolean;
  readonly validFrom: string;
  readonly validUntil: string;
  readonly active: boolean;
  readonly description: string;
  readonly reason: string;
}

export const EMPTY_DRAFT: RuleDraft = {
  target: "domain",
  operator: "equals",
  pattern: "",
  effect: "allow",
  priority: "",
  caseSensitive: false,
  matchSubdomains: false,
  validFrom: "",
  validUntil: "",
  active: true,
  description: "",
  reason: "",
};

const pad = (n: number): string => String(n).padStart(2, "0");

/** ISO 8601 -> valor de `datetime-local` (hora local). */
export function isoToInput(iso: string | null): string {
  if (iso === null) return "";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "";
  return `${String(d.getFullYear())}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

const inputToIso = (value: string): string | null => {
  if (value.trim() === "") return null;
  const d = new Date(value);
  return Number.isNaN(d.getTime()) ? null : d.toISOString();
};

export const draftOf = (r: EmailRule): RuleDraft => ({
  target: r.target,
  operator: r.operator,
  pattern: r.pattern,
  effect: r.effect,
  priority: String(r.priority),
  caseSensitive: r.caseSensitive,
  matchSubdomains: r.matchSubdomains,
  validFrom: isoToInput(r.validFrom),
  validUntil: isoToInput(r.validUntil),
  active: r.active,
  description: r.description ?? "",
  reason: r.reason ?? "",
});

/** Cuerpo de la API; el servidor decide si es válido (422 con códigos cerrados). */
export function draftBody(d: RuleDraft): Record<string, unknown> {
  const priority = d.priority.trim();
  return {
    target: d.target,
    operator: d.operator,
    pattern: d.pattern.trim(),
    effect: d.effect,
    ...(priority === "" ? {} : { priority: Number(priority) }),
    caseSensitive: d.caseSensitive,
    matchSubdomains: d.matchSubdomains,
    validFrom: inputToIso(d.validFrom),
    validUntil: inputToIso(d.validUntil),
    active: d.active,
    description: d.description.trim() === "" ? null : d.description.trim(),
    reason: d.reason.trim() === "" ? null : d.reason.trim(),
  };
}
