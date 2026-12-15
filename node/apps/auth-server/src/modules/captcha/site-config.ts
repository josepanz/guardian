// Configuración por sitio. Patrón: parser tolerante para lo que sale de la base (JSON no
// confiable: valores inválidos caen al default seguro) y validador estricto para lo que entra por
// la API de administración (lista de códigos de problema `sección.detalle`, nunca valores). Las respuestas del banco de
// adivinanzas entran en claro solo al validar y se guardan como HMAC (`sealRiddle`).
import {
  ACTION_RE,
  CLICK_MODES,
  ON_SUSPENDED,
  WIDGET_MODES,
  isGatewayProvider,
  isKindId,
  isRecord,
  LOCAL_KINDS,
  type GatewaySiteConfig,
  type LadderStep,
  type LocalKindId,
  type RiddleEntry,
  type ScoringConfig,
  type SiteConfig,
} from "./captcha.types";

export const DEFAULT_CONFIG: SiteConfig = {
  ladder: [
    { minScore: 0, kind: "pow" },
    { minScore: 35, kind: "arithmetic" },
    { minScore: 65, kind: "slider" },
  ],
  powBits: { min: 12, max: 20 },
  riddles: [],
  enforcedActions: [],
  bindIp: true,
  slider: { tolerancePx: 6, trackWidth: 280 },
  minSolveMs: { pow: 0, arithmetic: 700, riddle: 1500, slider: 900 },
  scoring: {
    perFailure: 20,
    webdriver: 40,
    clickSkipped: 30,
    clickTooFast: 20,
    noPointerMoves: 10,
    solveTooFast: 15,
  },
  interaction: { clickMode: "never", riskThreshold: 35 },
  widget: { mode: "managed" },
  onSuspended: "reject",
  defaultLocale: "es",
};

const SCORING_KEYS = [
  "perFailure",
  "webdriver",
  "clickSkipped",
  "clickTooFast",
  "noPointerMoves",
  "solveTooFast",
] as const;

const oneOf = <T extends string>(list: readonly T[], v: unknown): T | undefined =>
  list.find((x) => x === v);

function readScoring(raw: unknown): ScoringConfig {
  const o = isRecord(raw) ? raw : {};
  const out: Record<string, number> = { ...DEFAULT_CONFIG.scoring };
  for (const k of SCORING_KEYS) {
    // `perFailure` mínimo 1 (compatibilidad); los pesos de señal pueden ser 0 (apagados).
    out[k] = int(o[k], k === "perFailure" ? 1 : 0, 100) ?? DEFAULT_CONFIG.scoring[k];
  }
  return out as unknown as ScoringConfig;
}

function readInteraction(raw: unknown): SiteConfig["interaction"] {
  const o = isRecord(raw) ? raw : {};
  return {
    clickMode: oneOf(CLICK_MODES, o.clickMode) ?? DEFAULT_CONFIG.interaction.clickMode,
    riskThreshold: int(o.riskThreshold, 0, 100) ?? DEFAULT_CONFIG.interaction.riskThreshold,
  };
}

const LOCALE_RE = /^[a-z]{2}$/;
const RIDDLE_ID_RE = /^[a-z0-9][a-z0-9_-]{0,31}$/;

const int = (v: unknown, min: number, max: number): number | undefined =>
  typeof v === "number" && Number.isInteger(v) && v >= min && v <= max ? v : undefined;

/** Normaliza una respuesta: minúsculas, sin acentos, espacios colapsados y recortados. */
export function normalizeAnswer(raw: string): string {
  return raw
    .normalize("NFD")
    .replace(/\p{M}+/gu, "")
    .toLowerCase()
    .replace(/\s+/g, " ")
    .trim();
}

function parseLadder(raw: unknown): LadderStep[] | undefined {
  if (!Array.isArray(raw) || raw.length === 0 || raw.length > 8) return undefined;
  const steps: LadderStep[] = [];
  for (const item of raw as unknown[]) {
    if (!isRecord(item)) return undefined;
    const minScore = int(item.minScore, 0, 100);
    if (minScore === undefined || !isKindId(item.kind)) return undefined;
    steps.push({ minScore, kind: item.kind });
  }
  steps.sort((a, b) => a.minScore - b.minScore);
  if (steps[0]?.minScore !== 0) return undefined;
  if (new Set(steps.map((s) => s.minScore)).size !== steps.length) return undefined;
  return steps;
}

function parseGateway(raw: unknown): GatewaySiteConfig | undefined {
  if (!isRecord(raw) || !isGatewayProvider(raw.provider)) return undefined;
  const { siteKey, failover } = raw;
  if (typeof siteKey !== "string" || !/^[A-Za-z0-9_-]{1,128}$/.test(siteKey)) return undefined;
  if (typeof failover !== "boolean") return undefined;
  return { provider: raw.provider, siteKey, failover };
}

function parseStoredRiddles(raw: unknown): RiddleEntry[] {
  if (!Array.isArray(raw)) return [];
  const out: RiddleEntry[] = [];
  for (const item of raw as unknown[]) {
    if (!isRecord(item) || typeof item.id !== "string" || !isRecord(item.prompts)) continue;
    const prompts: Record<string, string> = {};
    for (const [lang, text] of Object.entries(item.prompts)) {
      if (LOCALE_RE.test(lang) && typeof text === "string") prompts[lang] = text;
    }
    const macs = Array.isArray(item.answerMacs)
      ? (item.answerMacs as unknown[]).filter((m): m is string => typeof m === "string")
      : [];
    if (RIDDLE_ID_RE.test(item.id) && macs.length > 0) {
      out.push({ id: item.id, prompts, answerMacs: macs });
    }
  }
  return out;
}

/** Lee la config guardada. Cualquier campo inválido vuelve a su default seguro. */
export function readSiteConfig(json: unknown): SiteConfig {
  const raw = isRecord(json) ? json : {};
  const gateway = parseGateway(raw.gateway);
  const pow = isRecord(raw.powBits) ? raw.powBits : {};
  const powMin = int(pow.min, 1, 24) ?? DEFAULT_CONFIG.powBits.min;
  const powMax = Math.max(powMin, int(pow.max, 1, 24) ?? DEFAULT_CONFIG.powBits.max);
  const slider = isRecord(raw.slider) ? raw.slider : {};
  const min = isRecord(raw.minSolveMs) ? raw.minSolveMs : {};
  const minSolveMs = { ...DEFAULT_CONFIG.minSolveMs };
  for (const kind of LOCAL_KINDS) {
    minSolveMs[kind] = int(min[kind], 0, 60_000) ?? DEFAULT_CONFIG.minSolveMs[kind];
  }
  return {
    ladder: parseLadder(raw.ladder) ?? DEFAULT_CONFIG.ladder,
    powBits: { min: powMin, max: powMax },
    riddles: parseStoredRiddles(raw.riddles),
    enforcedActions: Array.isArray(raw.enforcedActions)
      ? (raw.enforcedActions as unknown[]).filter(
          (a): a is string => typeof a === "string" && ACTION_RE.test(a),
        )
      : [],
    bindIp: typeof raw.bindIp === "boolean" ? raw.bindIp : DEFAULT_CONFIG.bindIp,
    ...(gateway === undefined ? {} : { gateway }),
    slider: {
      tolerancePx: int(slider.tolerancePx, 1, 50) ?? DEFAULT_CONFIG.slider.tolerancePx,
      trackWidth: int(slider.trackWidth, 120, 600) ?? DEFAULT_CONFIG.slider.trackWidth,
    },
    minSolveMs,
    scoring: readScoring(raw.scoring),
    interaction: readInteraction(raw.interaction),
    widget: {
      mode:
        oneOf(WIDGET_MODES, isRecord(raw.widget) ? raw.widget.mode : undefined) ??
        DEFAULT_CONFIG.widget.mode,
    },
    onSuspended: oneOf(ON_SUSPENDED, raw.onSuspended) ?? DEFAULT_CONFIG.onSuspended,
    defaultLocale:
      typeof raw.defaultLocale === "string" && LOCALE_RE.test(raw.defaultLocale)
        ? raw.defaultLocale
        : DEFAULT_CONFIG.defaultLocale,
  };
}

export type ConfigResult =
  | { readonly ok: true; readonly config: SiteConfig }
  | { readonly ok: false; readonly problems: readonly string[] };

export type RiddleSealer = (riddleId: string, normalizedAnswer: string) => string;

/** Referencia opaca posicional (`r1`..`rN`) de una respuesta dentro de `answerMacs`. */
export const answerRefs = (count: number): string[] =>
  Array.from({ length: count }, (_, i) => `r${String(i + 1)}`);

/** MACs conservados por `keepAnswers`; `undefined` si hay un problema (ya registrado). */
function resolveKeepAnswers(
  keep: unknown,
  existing: RiddleEntry | undefined,
  problems: string[],
): string[] | undefined {
  if (keep === undefined) return [];
  if (!Array.isArray(keep) || keep.length > 10 || !keep.every((k) => typeof k === "string")) {
    problems.push("riddles.keepList");
    return undefined;
  }
  if (existing === undefined) {
    problems.push("riddles.keepNew");
    return undefined;
  }
  const out: string[] = [];
  for (const ref of keep) {
    const mac = /^r[1-9]\d{0,1}$/.test(ref)
      ? existing.answerMacs[Number(ref.slice(1)) - 1]
      : undefined;
    if (mac === undefined) {
      problems.push("riddles.keepRef");
      return undefined;
    }
    out.push(mac);
  }
  return out;
}

/**
 * Semántica de reemplazo de lista: lo que llega ES el banco nuevo (las preguntas no enviadas se
 * eliminan). Para un `id` que ya existe en `base`, `answers` ausente conserva sus `answerMacs`
 * (los prompts siempre se reemplazan). `answers` solo reemplaza todas; `keepAnswers` (refs `rN`) más
 * `answers` conserva esas y suma las nuevas. El total es de 1 a 10. Un `id` nuevo exige `answers`.
 */
export function validateRiddles(
  raw: unknown,
  seal: RiddleSealer,
  problems: string[],
  base: readonly RiddleEntry[] = [],
): readonly RiddleEntry[] {
  if (!Array.isArray(raw) || raw.length > 50) {
    problems.push("riddles.list");
    return [];
  }
  const out: RiddleEntry[] = [];
  for (const item of raw as unknown[]) {
    if (!isRecord(item) || typeof item.id !== "string" || !RIDDLE_ID_RE.test(item.id)) {
      problems.push("riddles.id");
      continue;
    }
    const prompts: Record<string, string> = {};
    for (const [lang, text] of Object.entries(isRecord(item.prompts) ? item.prompts : {})) {
      if (
        LOCALE_RE.test(lang) &&
        typeof text === "string" &&
        text.length > 0 &&
        text.length < 300
      ) {
        prompts[lang] = text;
      }
    }
    if (Object.keys(prompts).length === 0) {
      problems.push("riddles.prompts");
      continue;
    }
    const id = item.id;
    const existing = base.find((r) => r.id === id);
    if (item.answers === undefined && item.keepAnswers === undefined) {
      if (existing === undefined) {
        problems.push("riddles.newNeedsAnswers");
        continue;
      }
      out.push({ id, prompts, answerMacs: existing.answerMacs });
      continue;
    }
    const kept = resolveKeepAnswers(item.keepAnswers, existing, problems);
    if (kept === undefined) continue;
    const fresh =
      item.answers === undefined
        ? []
        : Array.isArray(item.answers)
          ? (item.answers as unknown[]).filter((a): a is string => typeof a === "string")
          : [];
    const normalized = [...new Set(fresh.map(normalizeAnswer).filter((a) => a !== ""))];
    const macs = [...new Set([...kept, ...normalized.map((a) => seal(id, a))])];
    if (macs.length === 0 || macs.length > 10) {
      problems.push("riddles.answersCount");
      continue;
    }
    out.push({ id, prompts, answerMacs: macs });
  }
  if (new Set(out.map((r) => r.id)).size !== out.length) problems.push("riddles.duplicateIds");
  return out;
}

/**
 * Valida el documento que llega por la API de administración. Los campos ausentes toman el
 * default (o el valor `base` en una actualización parcial).
 */
export function validateSiteConfigInput(
  raw: unknown,
  seal: RiddleSealer,
  base: SiteConfig = DEFAULT_CONFIG,
): ConfigResult {
  if (!isRecord(raw)) return { ok: false, problems: ["config.object"] };
  const problems: string[] = [];
  let ladder = base.ladder;
  if (raw.ladder !== undefined) {
    const parsed = parseLadder(raw.ladder);
    if (parsed === undefined) problems.push("ladder.invalid");
    else ladder = parsed;
  }
  let gateway = base.gateway;
  if (raw.gateway !== undefined) {
    const parsed = parseGateway(raw.gateway);
    if (parsed === undefined) problems.push("gateway.invalid");
    else gateway = parsed;
  }
  if (ladder.some((s) => s.kind === "gateway") && gateway === undefined) {
    problems.push("ladder.gatewayRequired");
  }
  const enforced = raw.enforcedActions ?? base.enforcedActions;
  const actions =
    Array.isArray(enforced) &&
    (enforced as unknown[]).every((a) => typeof a === "string" && ACTION_RE.test(a))
      ? (enforced as string[])
      : undefined;
  if (actions === undefined) problems.push("enforcedActions.invalid");
  const riddles =
    raw.riddles === undefined
      ? base.riddles
      : validateRiddles(raw.riddles, seal, problems, base.riddles);
  const pow = raw.powBits === undefined ? base.powBits : parsePowBits(raw.powBits, problems);
  const bindIp = raw.bindIp ?? base.bindIp;
  if (typeof bindIp !== "boolean") problems.push("bindIp.invalid");
  const slider = raw.slider === undefined ? base.slider : parseSlider(raw.slider, problems);
  const minSolveMs =
    raw.minSolveMs === undefined ? base.minSolveMs : parseMinSolve(raw.minSolveMs, problems);
  const scoring =
    raw.scoring === undefined ? base.scoring : parseScoring(raw.scoring, base, problems);
  const interaction =
    raw.interaction === undefined
      ? base.interaction
      : parseInteraction(raw.interaction, base.interaction, problems);
  const widget =
    raw.widget === undefined ? base.widget : parseWidget(raw.widget, base.widget, problems);
  const onSuspended =
    raw.onSuspended === undefined ? base.onSuspended : oneOf(ON_SUSPENDED, raw.onSuspended);
  if (onSuspended === undefined) problems.push("onSuspended.invalid");
  const locale = raw.defaultLocale ?? base.defaultLocale;
  if (typeof locale !== "string" || !LOCALE_RE.test(locale)) problems.push("defaultLocale.invalid");
  if (
    problems.length > 0 ||
    onSuspended === undefined ||
    actions === undefined ||
    typeof bindIp !== "boolean" ||
    typeof locale !== "string"
  ) {
    return { ok: false, problems };
  }
  const config: SiteConfig = {
    ladder,
    powBits: pow,
    riddles,
    enforcedActions: actions,
    bindIp,
    ...(gateway === undefined ? {} : { gateway }),
    slider,
    minSolveMs,
    scoring,
    interaction,
    widget,
    onSuspended,
    defaultLocale: locale,
  };
  return { ok: true, config };
}

/** Actualización parcial de `scoring`: lo no enviado conserva el valor de `base`. */
function parseScoring(raw: unknown, base: SiteConfig, problems: string[]): ScoringConfig {
  if (!isRecord(raw)) {
    problems.push("scoring.invalid");
    return base.scoring;
  }
  const out: Record<string, number> = { ...base.scoring };
  for (const k of SCORING_KEYS) {
    if (raw[k] === undefined) continue;
    const v = int(raw[k], k === "perFailure" ? 1 : 0, 100);
    if (v === undefined) problems.push(`scoring.${k}`);
    else out[k] = v;
  }
  for (const k of Object.keys(raw)) {
    if (!(SCORING_KEYS as readonly string[]).includes(k)) problems.push(`scoring.${k}`);
  }
  return out as unknown as ScoringConfig;
}

function parseInteraction(
  raw: unknown,
  base: SiteConfig["interaction"],
  problems: string[],
): SiteConfig["interaction"] {
  if (!isRecord(raw)) {
    problems.push("interaction.invalid");
    return base;
  }
  let { clickMode, riskThreshold } = base;
  if (raw.clickMode !== undefined) {
    const m = oneOf(CLICK_MODES, raw.clickMode);
    if (m === undefined) problems.push("interaction.clickMode");
    else clickMode = m;
  }
  if (raw.riskThreshold !== undefined) {
    const v = int(raw.riskThreshold, 0, 100);
    if (v === undefined) problems.push("interaction.riskThreshold");
    else riskThreshold = v;
  }
  return { clickMode, riskThreshold };
}

function parseWidget(
  raw: unknown,
  base: SiteConfig["widget"],
  problems: string[],
): SiteConfig["widget"] {
  const mode = isRecord(raw) ? oneOf(WIDGET_MODES, raw.mode ?? base.mode) : undefined;
  if (mode === undefined) {
    problems.push("widget.mode");
    return base;
  }
  return { mode };
}

function parsePowBits(raw: unknown, problems: string[]): SiteConfig["powBits"] {
  const o = isRecord(raw) ? raw : {};
  const min = int(o.min, 1, 24);
  const max = int(o.max, 1, 24);
  if (min === undefined || max === undefined || max < min) {
    problems.push("powBits.invalid");
    return DEFAULT_CONFIG.powBits;
  }
  return { min, max };
}

function parseSlider(raw: unknown, problems: string[]): SiteConfig["slider"] {
  const o = isRecord(raw) ? raw : {};
  const tolerancePx = int(o.tolerancePx, 1, 50);
  const trackWidth = int(o.trackWidth, 120, 600);
  if (tolerancePx === undefined || trackWidth === undefined) {
    problems.push("slider.invalid");
    return DEFAULT_CONFIG.slider;
  }
  return { tolerancePx, trackWidth };
}

function parseMinSolve(raw: unknown, problems: string[]): SiteConfig["minSolveMs"] {
  const o = isRecord(raw) ? raw : {};
  const out: Record<LocalKindId, number> = { ...DEFAULT_CONFIG.minSolveMs };
  for (const kind of LOCAL_KINDS) {
    if (o[kind] === undefined) continue;
    const v = int(o[kind], 0, 60_000);
    if (v === undefined) problems.push(`minSolveMs.${kind}`);
    else out[kind] = v;
  }
  return out;
}

/** Documento a persistir (JSON plano; sin respuestas en claro). */
export function storableConfig(c: SiteConfig): Record<string, unknown> {
  return { ...c };
}
