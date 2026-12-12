// Configuración por sitio. Patrón: parser tolerante para lo que sale de la base (JSON no
// confiable: valores inválidos caen al default seguro) y validador estricto para lo que entra por
// la API de administración (lista de problemas, nunca valores). Las respuestas del banco de
// adivinanzas entran en claro solo al validar y se guardan como HMAC (`sealRiddle`).
import {
  ACTION_RE,
  isGatewayProvider,
  isKindId,
  isRecord,
  LOCAL_KINDS,
  type GatewaySiteConfig,
  type LadderStep,
  type LocalKindId,
  type RiddleEntry,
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
  scoring: { perFailure: 20 },
  defaultLocale: "es",
};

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
  const scoring = isRecord(raw.scoring) ? raw.scoring : {};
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
    scoring: { perFailure: int(scoring.perFailure, 1, 100) ?? DEFAULT_CONFIG.scoring.perFailure },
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

function validateRiddles(
  raw: unknown,
  seal: RiddleSealer,
  problems: string[],
): readonly RiddleEntry[] {
  if (!Array.isArray(raw) || raw.length > 50) {
    problems.push("riddles: se espera una lista de hasta 50 entradas");
    return [];
  }
  const out: RiddleEntry[] = [];
  for (const item of raw as unknown[]) {
    if (!isRecord(item) || typeof item.id !== "string" || !RIDDLE_ID_RE.test(item.id)) {
      problems.push("riddles: id inválido");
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
    const answers = Array.isArray(item.answers)
      ? (item.answers as unknown[]).filter((a): a is string => typeof a === "string")
      : [];
    const normalized = [...new Set(answers.map(normalizeAnswer).filter((a) => a !== ""))];
    if (Object.keys(prompts).length === 0 || normalized.length === 0 || normalized.length > 10) {
      problems.push("riddles: cada entrada exige prompts por idioma y de 1 a 10 respuestas");
      continue;
    }
    out.push({
      id: item.id,
      prompts,
      answerMacs: normalized.map((a) => seal(item.id as string, a)),
    });
  }
  if (new Set(out.map((r) => r.id)).size !== out.length) problems.push("riddles: ids repetidos");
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
  if (!isRecord(raw)) return { ok: false, problems: ["config: se espera un objeto"] };
  const problems: string[] = [];
  let ladder = base.ladder;
  if (raw.ladder !== undefined) {
    const parsed = parseLadder(raw.ladder);
    if (parsed === undefined) problems.push("ladder: escalones inválidos (el primero en 0)");
    else ladder = parsed;
  }
  let gateway = base.gateway;
  if (raw.gateway !== undefined) {
    const parsed = parseGateway(raw.gateway);
    if (parsed === undefined) problems.push("gateway: proveedor, siteKey y failover obligatorios");
    else gateway = parsed;
  }
  if (ladder.some((s) => s.kind === "gateway") && gateway === undefined) {
    problems.push("ladder: el escalón gateway requiere la sección gateway");
  }
  const enforced = raw.enforcedActions ?? base.enforcedActions;
  const actions =
    Array.isArray(enforced) &&
    (enforced as unknown[]).every((a) => typeof a === "string" && ACTION_RE.test(a))
      ? (enforced as string[])
      : undefined;
  if (actions === undefined) problems.push("enforcedActions: acciones inválidas");
  const riddles =
    raw.riddles === undefined ? base.riddles : validateRiddles(raw.riddles, seal, problems);
  const pow = raw.powBits === undefined ? base.powBits : parsePowBits(raw.powBits, problems);
  const bindIp = raw.bindIp ?? base.bindIp;
  if (typeof bindIp !== "boolean") problems.push("bindIp: se espera booleano");
  const slider = raw.slider === undefined ? base.slider : parseSlider(raw.slider, problems);
  const minSolveMs =
    raw.minSolveMs === undefined ? base.minSolveMs : parseMinSolve(raw.minSolveMs, problems);
  const perFailure = isRecord(raw.scoring) ? int(raw.scoring.perFailure, 1, 100) : undefined;
  if (raw.scoring !== undefined && perFailure === undefined) {
    problems.push("scoring.perFailure: entero entre 1 y 100");
  }
  const locale = raw.defaultLocale ?? base.defaultLocale;
  if (typeof locale !== "string" || !LOCALE_RE.test(locale))
    problems.push("defaultLocale inválido");
  if (
    problems.length > 0 ||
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
    scoring: { perFailure: perFailure ?? base.scoring.perFailure },
    defaultLocale: locale,
  };
  return { ok: true, config };
}

function parsePowBits(raw: unknown, problems: string[]): SiteConfig["powBits"] {
  const o = isRecord(raw) ? raw : {};
  const min = int(o.min, 1, 24);
  const max = int(o.max, 1, 24);
  if (min === undefined || max === undefined || max < min) {
    problems.push("powBits: min y max entre 1 y 24, con max >= min");
    return DEFAULT_CONFIG.powBits;
  }
  return { min, max };
}

function parseSlider(raw: unknown, problems: string[]): SiteConfig["slider"] {
  const o = isRecord(raw) ? raw : {};
  const tolerancePx = int(o.tolerancePx, 1, 50);
  const trackWidth = int(o.trackWidth, 120, 600);
  if (tolerancePx === undefined || trackWidth === undefined) {
    problems.push("slider: tolerancePx (1..50) y trackWidth (120..600)");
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
    if (v === undefined) problems.push(`minSolveMs.${kind}: entero entre 0 y 60000`);
    else out[kind] = v;
  }
  return out;
}

/** Documento a persistir (JSON plano; sin respuestas en claro). */
export function storableConfig(c: SiteConfig): Record<string, unknown> {
  return { ...c };
}
