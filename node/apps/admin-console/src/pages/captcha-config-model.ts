// Modelo del editor de configuración del captcha. Patrón: funciones puras — el formulario se
// precarga de la config que devuelve el servidor, y de él se derivan las SECCIONES a enviar (solo
// las que cambiaron). Las respuestas de las adivinanzas son de solo escritura: el servidor nunca las
// devuelve (solo su cantidad y referencias opacas `r1..rN`); acá solo existen mientras se escriben.
import { bool, isRecord, num, obj, str, type Json, type Parser } from "../api/parse";

export const LOCAL_KINDS = ["pow", "arithmetic", "riddle", "slider"] as const;
export const KINDS = [...LOCAL_KINDS, "gateway"] as const;
export const PROVIDERS = ["turnstile", "hcaptcha", "recaptcha"] as const;
/** Idiomas con campo propio; los demás que traiga el servidor se preservan sin editarse. */
export const PROMPT_LANGS = ["es", "en", "pt"] as const;
export const ANSWERS_MAX = 10;
const RIDDLE_ID_RE = /^[a-z0-9][a-z0-9_-]{0,31}$/;
const ACTION_RE = /^[a-z][a-z0-9_-]{0,31}$/;
const LOCALE_RE = /^[a-z]{2}$/;

export interface SiteDetail {
  readonly id: string;
  readonly name: string;
  readonly version: number;
  readonly hasGatewaySecret: boolean;
  readonly config: Json;
}
export const siteDetail: Parser<SiteDetail> = obj<SiteDetail>({
  id: str,
  name: str,
  version: num,
  hasGatewaySecret: bool,
  config: (v) => (isRecord(v) ? v : undefined),
});

export interface StepDraft {
  readonly minScore: string;
  readonly kind: string;
}

export interface RiddleDraft {
  /** Clave de React estable en la sesión de edición. */
  readonly key: string;
  readonly id: string;
  /** `true` si ya existe en el servidor (identificador fijo y respuestas conservables). */
  readonly existing: boolean;
  /** Textos por idioma (incluye idiomas ajenos a es/en/pt, que se preservan). */
  readonly prompts: Readonly<Record<string, string>>;
  /** Referencias opacas de las respuestas actuales (`r1..rN`), en el orden del servidor. */
  readonly refs: readonly string[];
  /** Referencias marcadas para quitar. */
  readonly removed: readonly string[];
  /** Respuestas nuevas, una por línea. Solo viven en el estado de la pantalla. */
  readonly newAnswers: string;
}

export interface FormState {
  readonly ladder: readonly StepDraft[];
  readonly powMin: string;
  readonly powMax: string;
  readonly sliderTolerance: string;
  readonly sliderTrack: string;
  readonly minSolve: Readonly<Record<string, string>>;
  readonly perFailure: string;
  readonly enforced: string;
  readonly bindIp: boolean;
  readonly defaultLocale: string;
  readonly gatewayProvider: string;
  readonly gatewaySiteKey: string;
  readonly gatewayFailover: boolean;
  readonly riddles: readonly RiddleDraft[];
}

const asText = (v: unknown, fallback: string): string =>
  typeof v === "number" ? String(v) : typeof v === "string" ? v : fallback;

/** Precarga TODO el formulario desde la config pública del servidor (lectura defensiva). */
export function formFromConfig(config: Json): FormState {
  const rec = (v: unknown): Json => (isRecord(v) ? v : {});
  const pow = rec(config.powBits);
  const slider = rec(config.slider);
  const min = rec(config.minSolveMs);
  const gateway = rec(config.gateway);
  const ladder = Array.isArray(config.ladder) ? (config.ladder as unknown[]) : [];
  const riddles = Array.isArray(config.riddles) ? (config.riddles as unknown[]) : [];
  return {
    ladder: ladder.map((s) => ({
      minScore: asText(rec(s).minScore, "0"),
      kind: asText(rec(s).kind, "pow"),
    })),
    powMin: asText(pow.min, ""),
    powMax: asText(pow.max, ""),
    sliderTolerance: asText(slider.tolerancePx, ""),
    sliderTrack: asText(slider.trackWidth, ""),
    minSolve: Object.fromEntries(LOCAL_KINDS.map((k) => [k, asText(min[k], "")])),
    perFailure: asText(rec(config.scoring).perFailure, ""),
    enforced: Array.isArray(config.enforcedActions)
      ? (config.enforcedActions as unknown[]).filter((a) => typeof a === "string").join(", ")
      : "",
    bindIp: config.bindIp === true,
    defaultLocale: asText(config.defaultLocale, "es"),
    gatewayProvider: asText(gateway.provider, PROVIDERS[0]),
    gatewaySiteKey: asText(gateway.siteKey, ""),
    gatewayFailover: gateway.failover === true,
    riddles: riddles.flatMap((r, i) => {
      const o = rec(r);
      const id = str(o.id);
      if (id === undefined) return [];
      const prompts: Record<string, string> = {};
      for (const [lang, text] of Object.entries(rec(o.prompts))) {
        if (typeof text === "string") prompts[lang] = text;
      }
      const refs = Array.isArray(o.answerRefs)
        ? (o.answerRefs as unknown[]).filter((x): x is string => typeof x === "string")
        : [];
      return [
        { key: `e${String(i)}`, id, existing: true, prompts, refs, removed: [], newAnswers: "" },
      ];
    }),
  };
}

/** Líneas de respuesta escritas: recortadas y sin vacías (el servidor normaliza y deduplica). */
export const answerLines = (text: string): string[] =>
  text
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l !== "");

const intOf = (text: string): number | undefined =>
  /^-?\d{1,9}$/.test(text.trim()) ? Number(text.trim()) : undefined;

export interface Sections {
  /** Valor de cada sección tal como viajaría (solo secciones válidas). */
  readonly values: Readonly<Record<string, unknown>>;
  /** Códigos de problema locales (mismos códigos que el servidor, `captchaCfg.problem.*`). */
  readonly errors: readonly string[];
}

/** `answers`/`keepAnswers` de una pregunta existente solo si el admin tocó sus respuestas. */
function riddleItem(r: RiddleDraft, errors: string[]): Record<string, unknown> {
  const prompts = Object.fromEntries(
    Object.entries(r.prompts)
      .map(([k, v]) => [k, v.trim()] as const)
      .filter(([, v]) => v !== ""),
  );
  if (Object.keys(prompts).length === 0) errors.push("riddles.prompts");
  if (!RIDDLE_ID_RE.test(r.id)) errors.push("riddles.id");
  const item: Record<string, unknown> = { id: r.id, prompts };
  const fresh = answerLines(r.newAnswers);
  if (!r.existing) {
    if (fresh.length === 0) errors.push("riddles.newNeedsAnswers");
    else item.answers = fresh;
    return item;
  }
  if (r.removed.length === 0 && fresh.length === 0) return item;
  const keep = r.refs.filter((ref) => !r.removed.includes(ref));
  if (keep.length + fresh.length === 0 || keep.length + fresh.length > ANSWERS_MAX) {
    errors.push("riddles.answersCount");
  }
  item.keepAnswers = keep;
  if (fresh.length > 0) item.answers = fresh;
  return item;
}

/** Secciones del formulario. Los valores numéricos inválidos dan error local y no se incluyen. */
export function sectionsOf(form: FormState): Sections {
  const values: Record<string, unknown> = {};
  const errors: string[] = [];
  const bad = (code: string): void => {
    if (!errors.includes(code)) errors.push(code);
  };
  const ladder = form.ladder.map((s) => ({ minScore: intOf(s.minScore), kind: s.kind }));
  if (ladder.length > 0 && ladder.every((s) => s.minScore !== undefined)) {
    values.ladder = ladder;
  } else bad("ladder.invalid");
  const powMin = intOf(form.powMin);
  const powMax = intOf(form.powMax);
  if (powMin === undefined || powMax === undefined) bad("powBits.invalid");
  else values.powBits = { min: powMin, max: powMax };
  const tol = intOf(form.sliderTolerance);
  const track = intOf(form.sliderTrack);
  if (tol === undefined || track === undefined) bad("slider.invalid");
  else values.slider = { tolerancePx: tol, trackWidth: track };
  const minSolve: Record<string, number> = {};
  for (const k of LOCAL_KINDS) {
    const v = intOf(form.minSolve[k] ?? "");
    if (v === undefined) bad(`minSolveMs.${k}`);
    else minSolve[k] = v;
  }
  if (Object.keys(minSolve).length === LOCAL_KINDS.length) values.minSolveMs = minSolve;
  const perFailure = intOf(form.perFailure);
  if (perFailure === undefined) bad("scoring.perFailure");
  else values.scoring = { perFailure };
  const actions = form.enforced.split(/[\s,]+/).filter((a) => a !== "");
  if (actions.every((a) => ACTION_RE.test(a))) values.enforcedActions = actions;
  else bad("enforcedActions.invalid");
  values.bindIp = form.bindIp;
  if (LOCALE_RE.test(form.defaultLocale)) values.defaultLocale = form.defaultLocale;
  else bad("defaultLocale.invalid");
  if (form.gatewaySiteKey.trim() !== "") {
    values.gateway = {
      provider: form.gatewayProvider,
      siteKey: form.gatewaySiteKey.trim(),
      failover: form.gatewayFailover,
    };
  }
  const items = form.riddles.map((r) => riddleItem(r, errors));
  if (new Set(form.riddles.map((r) => r.id)).size !== form.riddles.length) {
    bad("riddles.duplicateIds");
  }
  values.riddles = items;
  return { values, errors: [...new Set(errors)] };
}

export interface Changes {
  readonly sections: Readonly<Record<string, unknown>>;
  readonly names: readonly string[];
}

const canonical = (v: unknown): string =>
  JSON.stringify(v, (_k, x: unknown) =>
    isRecord(x)
      ? Object.fromEntries(Object.entries(x).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)))
      : x,
  );

/** Secciones cuyo valor difiere de lo precargado. Vacío si no cambió nada. */
export function changedSections(initial: FormState, current: FormState): Changes {
  const before = sectionsOf(initial).values;
  const now = sectionsOf(current).values;
  const sections: Record<string, unknown> = {};
  for (const [name, value] of Object.entries(now)) {
    if (canonical(value) !== canonical(before[name])) sections[name] = value;
  }
  return { sections, names: Object.keys(sections) };
}

/** Copia del payload con las respuestas en claro ocultas (para la vista JSON y el resumen). */
export function redacted(sections: Readonly<Record<string, unknown>>): unknown {
  const list = sections.riddles;
  if (!Array.isArray(list)) return sections;
  return {
    ...sections,
    riddles: (list as unknown[]).map((r) =>
      isRecord(r) && Array.isArray(r.answers) ? { ...r, answers: r.answers.map(() => "***") } : r,
    ),
  };
}

export interface RiddleChange {
  readonly id: string;
  readonly kind: "added" | "removed" | "edited";
  readonly added: number;
  readonly removed: number;
}

/** Diferencias de riddles para el resumen previo a confirmar (sin mostrar respuestas). */
export function riddleChanges(initial: FormState, current: FormState): RiddleChange[] {
  const out: RiddleChange[] = [];
  for (const r of current.riddles) {
    const prev = initial.riddles.find((p) => p.id === r.id);
    const added = answerLines(r.newAnswers).length;
    if (prev === undefined) {
      out.push({ id: r.id, kind: "added", added, removed: 0 });
    } else if (
      canonical(prev.prompts) !== canonical(trimmed(r.prompts)) ||
      added > 0 ||
      r.removed.length > 0
    ) {
      out.push({ id: r.id, kind: "edited", added, removed: r.removed.length });
    }
  }
  for (const p of initial.riddles) {
    if (!current.riddles.some((r) => r.id === p.id)) {
      out.push({ id: p.id, kind: "removed", added: 0, removed: 0 });
    }
  }
  return out;
}

function trimmed(prompts: Readonly<Record<string, string>>): Record<string, string> {
  return Object.fromEntries(
    Object.entries(prompts)
      .map(([k, v]) => [k, v.trim()] as const)
      .filter(([, v]) => v !== ""),
  );
}
