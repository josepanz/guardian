// Configuración por sitio. Patrón: parser tolerante para lo que sale de la base (JSON no
// confiable: valores inválidos caen al default seguro) y validador estricto para lo que entra por
// la API de administración (lista de códigos de problema `sección.detalle`, nunca valores). Las respuestas del banco de
// adivinanzas entran en claro solo al validar y se guardan como HMAC (`sealRiddle`).
import {
  ACTION_RE,
  DEFAULT_CLIENT_FAILOVER_EXTRA_BITS,
  DEFAULT_GATEWAY_MIN_SCORE,
  CLICK_MODES,
  ON_SUSPENDED,
  WIDGET_MODES,
  PROVIDER_RENDERS,
  GATEWAY_APPEARANCES,
  isGatewayProvider,
  isKindId,
  isRecord,
  LOCAL_KINDS,
  type GatewaySiteConfig,
  type LadderStep,
  type LocalKindId,
  type EscalationConfig,
  type EventsConfig,
  type RateLimitConfig,
  type RiddleEntry,
  type ScoringConfig,
  type SiteConfig,
  type WidgetFooter,
} from "./captcha.types";
import { hostAllowed } from "./hosts";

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
  widget: { mode: "managed", providerRender: "frame", minVerifyingMs: 800, footer: null },
  onSuspended: "reject",
  defaultLocale: "es",
  rateLimit: {},
  escalation: {
    enabled: true,
    windowSeconds: 600,
    everyAttempts: 10,
    powBitsPerStep: 2,
    requireGatewayAt: 20,
    blockAt: null,
    failoverQuota: 2,
  },
  events: { storeClientIp: true, storeUserAgent: true },
};

const RATE_KEYS = ["issuePerMinute", "redeemPerMinute", "siteverifyPerMinute"] as const;
const RATE_MAX = 100_000;
const RETENTION_MAX = 365;

function readRateLimit(raw: unknown): RateLimitConfig {
  const o = isRecord(raw) ? raw : {};
  const out: Record<string, number> = {};
  for (const k of RATE_KEYS) {
    const v = int(o[k], 1, RATE_MAX);
    if (v !== undefined) out[k] = v;
  }
  return out;
}

const ESC_VOLUME_MAX = 100_000;

/** Lectura tolerante. Un `blockAt` que no supera a `requireGatewayAt` se ignora para el gateway (se conserva el bloqueo). */
function readEscalation(raw: unknown): EscalationConfig {
  const d = DEFAULT_CONFIG.escalation;
  const o = isRecord(raw) ? raw : {};
  const nullable = (v: unknown, dflt: number | null): number | null =>
    v === null ? null : (int(v, 1, ESC_VOLUME_MAX) ?? dflt);
  const blockAt = nullable(o.blockAt, d.blockAt);
  let requireGatewayAt = nullable(o.requireGatewayAt, d.requireGatewayAt);
  if (blockAt !== null && requireGatewayAt !== null && blockAt <= requireGatewayAt) {
    requireGatewayAt = null; // incoherente: se prefiere el bloqueo (lo más cerrado)
  }
  return {
    enabled: typeof o.enabled === "boolean" ? o.enabled : d.enabled,
    windowSeconds: int(o.windowSeconds, 60, 3600) ?? d.windowSeconds,
    everyAttempts: int(o.everyAttempts, 2, 1000) ?? d.everyAttempts,
    powBitsPerStep: int(o.powBitsPerStep, 0, 8) ?? d.powBitsPerStep,
    requireGatewayAt,
    blockAt,
    failoverQuota: int(o.failoverQuota, 0, 20) ?? d.failoverQuota,
  };
}

const ESCALATION_KEYS = [
  "enabled",
  "windowSeconds",
  "everyAttempts",
  "powBitsPerStep",
  "requireGatewayAt",
  "blockAt",
  "failoverQuota",
] as const;

/** Actualización parcial de `escalation`: lo no enviado conserva `base`; `null` apaga `requireGatewayAt`/`blockAt`. */
function parseEscalation(
  raw: unknown,
  base: EscalationConfig,
  problems: string[],
): EscalationConfig {
  if (!isRecord(raw)) {
    problems.push("escalation.invalid");
    return base;
  }
  const out: { -readonly [K in keyof EscalationConfig]: EscalationConfig[K] } = { ...base };
  for (const k of Object.keys(raw)) {
    if (!(ESCALATION_KEYS as readonly string[]).includes(k)) problems.push(`escalation.${k}`);
  }
  const num = (
    k: "windowSeconds" | "everyAttempts" | "powBitsPerStep" | "failoverQuota",
    lo: number,
    hi: number,
  ): void => {
    if (raw[k] === undefined) return;
    const v = int(raw[k], lo, hi);
    if (v === undefined) problems.push(`escalation.${k}`);
    else out[k] = v;
  };
  if (raw.enabled !== undefined) {
    if (typeof raw.enabled !== "boolean") problems.push("escalation.enabled");
    else out.enabled = raw.enabled;
  }
  num("windowSeconds", 60, 3600);
  num("everyAttempts", 2, 1000);
  num("powBitsPerStep", 0, 8);
  num("failoverQuota", 0, 20);
  for (const k of ["requireGatewayAt", "blockAt"] as const) {
    if (raw[k] === undefined) continue;
    if (raw[k] === null) out[k] = null;
    else {
      const v = int(raw[k], 1, ESC_VOLUME_MAX);
      if (v === undefined) problems.push(`escalation.${k}`);
      else out[k] = v;
    }
  }
  if (
    out.blockAt !== null &&
    out.requireGatewayAt !== null &&
    out.blockAt <= out.requireGatewayAt
  ) {
    problems.push("escalation.blockAt");
  }
  return out;
}

function readEvents(raw: unknown): EventsConfig {
  const o = isRecord(raw) ? raw : {};
  const retentionDays = int(o.retentionDays, 1, RETENTION_MAX);
  return {
    // Encendidos salvo que el sitio los haya apagado explícitamente.
    storeClientIp: o.storeClientIp !== false,
    storeUserAgent: o.storeUserAgent !== false,
    ...(retentionDays === undefined ? {} : { retentionDays }),
  };
}

/** Reemplazo completo de `rateLimit` (lo no enviado queda sin límite propio). */
function parseRateLimit(raw: unknown, problems: string[]): RateLimitConfig {
  if (!isRecord(raw)) {
    problems.push("rateLimit.invalid");
    return {};
  }
  const out: Record<string, number> = {};
  for (const [k, v] of Object.entries(raw)) {
    if (!(RATE_KEYS as readonly string[]).includes(k)) problems.push(`rateLimit.${k}`);
    else if (int(v, 1, RATE_MAX) === undefined) problems.push(`rateLimit.${k}`);
    else out[k] = v as number;
  }
  return out;
}

/** Reemplazo completo de `events` (lo no enviado vuelve al default: encendido). */
function parseEvents(raw: unknown, problems: string[]): EventsConfig {
  if (!isRecord(raw)) {
    problems.push("events.invalid");
    return DEFAULT_CONFIG.events;
  }
  let { storeClientIp, storeUserAgent } = DEFAULT_CONFIG.events;
  let retentionDays: number | undefined;
  for (const [k, v] of Object.entries(raw)) {
    if (k === "storeClientIp" || k === "storeUserAgent") {
      if (typeof v !== "boolean") problems.push(`events.${k}`);
      else if (k === "storeClientIp") storeClientIp = v;
      else storeUserAgent = v;
    } else if (k === "retentionDays") {
      const days = int(v, 1, RETENTION_MAX);
      if (days === undefined) problems.push("events.retentionDays");
      else retentionDays = days;
    } else problems.push(`events.${k}`);
  }
  return {
    storeClientIp,
    storeUserAgent,
    ...(retentionDays === undefined ? {} : { retentionDays }),
  };
}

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

/** Lectura tolerante: los campos nuevos inválidos o ausentes toman su default seguro. */
function parseGateway(raw: unknown): GatewaySiteConfig | undefined {
  if (!isRecord(raw) || !isGatewayProvider(raw.provider)) return undefined;
  const { siteKey, failover } = raw;
  if (typeof siteKey !== "string" || !/^[A-Za-z0-9_-]{1,128}$/.test(siteKey)) return undefined;
  if (typeof failover !== "boolean") return undefined;
  const appearance = oneOf(GATEWAY_APPEARANCES, raw.appearance);
  return {
    ...(appearance === undefined ? {} : { appearance }),
    provider: raw.provider,
    siteKey,
    failover,
    minScore: score(raw.minScore) ?? DEFAULT_GATEWAY_MIN_SCORE,
    clientFailoverExtraBits:
      int(raw.clientFailoverExtraBits, 0, 8) ?? DEFAULT_CLIENT_FAILOVER_EXTRA_BITS,
  };
}

const score = (v: unknown): number | undefined =>
  typeof v === "number" && Number.isFinite(v) && v >= 0 && v <= 1 ? v : undefined;

/** Validación estricta de la API: cada campo nuevo inválido da su propio código. */
function parseGatewayStrict(raw: unknown, problems: string[]): GatewaySiteConfig | undefined {
  const before = problems.length;
  if (isRecord(raw)) {
    if (raw.minScore !== undefined && score(raw.minScore) === undefined) {
      problems.push("gateway.minScore");
    }
    if (raw.appearance !== undefined && oneOf(GATEWAY_APPEARANCES, raw.appearance) === undefined) {
      problems.push("gateway.appearance");
    }
    if (
      raw.clientFailoverExtraBits !== undefined &&
      int(raw.clientFailoverExtraBits, 0, 8) === undefined
    ) {
      problems.push("gateway.clientFailoverExtraBits");
    }
  }
  const parsed = parseGateway(raw);
  if (parsed === undefined) problems.push("gateway.invalid");
  return problems.length > before ? undefined : parsed;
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
    widget: readWidget(raw.widget),
    onSuspended: oneOf(ON_SUSPENDED, raw.onSuspended) ?? DEFAULT_CONFIG.onSuspended,
    defaultLocale:
      typeof raw.defaultLocale === "string" && LOCALE_RE.test(raw.defaultLocale)
        ? raw.defaultLocale
        : DEFAULT_CONFIG.defaultLocale,
    rateLimit: readRateLimit(raw.rateLimit),
    escalation: readEscalation(raw.escalation),
    events: readEvents(raw.events),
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
    const parsed = parseGatewayStrict(raw.gateway, problems);
    if (parsed !== undefined) gateway = parsed;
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
  const rateLimit =
    raw.rateLimit === undefined ? base.rateLimit : parseRateLimit(raw.rateLimit, problems);
  const escalation =
    raw.escalation === undefined
      ? base.escalation
      : parseEscalation(raw.escalation, base.escalation, problems);
  const events = raw.events === undefined ? base.events : parseEvents(raw.events, problems);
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
    rateLimit,
    escalation,
    events,
  };
  return { ok: true, config };
}

/** Host de la login-ui propia de guardian (`LOGIN_UI_URL`), en minúsculas y sin puerto. */
export function loginUiHostOf(loginUiUrl: string): string {
  return new URL(loginUiUrl).hostname.toLowerCase();
}

/** Acciones que exige el propio guardian (`@RequireCaptcha`) y que resuelve su login-ui. */
export const LOGIN_UI_ACTIONS: readonly string[] = ["login", "register", "reset"];

/**
 * Resguardo del login propio: un sitio con `login`, `register` o `reset` en `enforcedActions` lo
 * toma la login-ui de guardian. Para no dejar afuera a nadie exige que (1) sus hostnames admitan el
 * host de la login-ui (si no, `frame-ancestors` del iframe la bloquea) y (2) que el proveedor no se
 * dibuje en la página host (la CSP de la login-ui no deja scripts de terceros). Un sitio sin esas
 * acciones (p. ej. `contact` de otro producto, verificado por `siteverify`) no tiene nada que
 * resguardar. Devuelve códigos estables, nunca valores.
 */
export function loginUiGuardProblems(
  config: Pick<SiteConfig, "enforcedActions" | "widget">,
  allowedHosts: readonly string[],
  loginUiHost: string,
): string[] {
  if (!config.enforcedActions.some((a) => LOGIN_UI_ACTIONS.includes(a))) return [];
  const problems: string[] = [];
  if (!hostAllowed(loginUiHost, allowedHosts))
    problems.push("enforcedActions.loginUiHostNotAllowed");
  if (config.widget.providerRender === "host") problems.push("enforcedActions.providerRenderHost");
  return problems;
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

export const MIN_VERIFYING_MS_MAX = 3000;
const FOOTER_TEXT_MAX = 60;
const FOOTER_LINK_TEXT_MAX = 30;
const FOOTER_URL_MAX = 300;
/** Texto plano del pie: sin caracteres de control ni `<`/`>` (nada de HTML del integrador). */
const FOOTER_FORBIDDEN = /[\u0000-\u001f\u007f<>]/;

const footerText = (v: unknown, max: number): string | undefined => {
  if (typeof v !== "string" || FOOTER_FORBIDDEN.test(v)) return undefined;
  const t = v.trim();
  return t.length >= 1 && t.length <= max ? t : undefined;
};

/** Enlace del pie: `https`, sin credenciales y de hasta 300 caracteres. */
function footerUrl(v: unknown): string | undefined {
  if (typeof v !== "string" || v.length > FOOTER_URL_MAX || v.trim() !== v) return undefined;
  let url: URL;
  try {
    url = new URL(v);
  } catch {
    return undefined;
  }
  return url.protocol === "https:" &&
    url.hostname !== "" &&
    url.username === "" &&
    url.password === ""
    ? v
    : undefined;
}

/**
 * Pie del widget: `null` (sin pie) u objeto `{ text, linkText?, linkUrl? }` con el enlace completo o
 * ausente. Devuelve el valor y los códigos de problema (vacíos si es válido).
 */
export function parseWidgetFooter(raw: unknown): {
  footer: WidgetFooter | null;
  problems: string[];
} {
  if (raw === null) return { footer: null, problems: [] };
  if (!isRecord(raw)) return { footer: null, problems: ["widget.footer"] };
  const problems: string[] = [];
  for (const k of Object.keys(raw)) {
    if (!["text", "linkText", "linkUrl"].includes(k)) problems.push("widget.footer");
  }
  const text = footerText(raw.text, FOOTER_TEXT_MAX);
  if (text === undefined) problems.push("widget.footer.text");
  const hasLinkText = raw.linkText !== undefined && raw.linkText !== null;
  const hasLinkUrl = raw.linkUrl !== undefined && raw.linkUrl !== null;
  const linkText = hasLinkText ? footerText(raw.linkText, FOOTER_LINK_TEXT_MAX) : undefined;
  const linkUrl = hasLinkUrl ? footerUrl(raw.linkUrl) : undefined;
  if (hasLinkText && linkText === undefined) problems.push("widget.footer.linkText");
  if (hasLinkUrl && linkUrl === undefined) problems.push("widget.footer.linkUrl");
  if (hasLinkText !== hasLinkUrl) problems.push("widget.footer.link");
  if (problems.length > 0 || text === undefined)
    return { footer: null, problems: [...new Set(problems)] };
  return {
    footer:
      linkText !== undefined && linkUrl !== undefined ? { text, linkText, linkUrl } : { text },
    problems: [],
  };
}

function parseWidget(
  raw: unknown,
  base: SiteConfig["widget"],
  problems: string[],
): SiteConfig["widget"] {
  if (!isRecord(raw)) {
    problems.push("widget.mode");
    return base;
  }
  const before = problems.length;
  const mode = oneOf(WIDGET_MODES, raw.mode ?? base.mode);
  const providerRender = oneOf(PROVIDER_RENDERS, raw.providerRender ?? base.providerRender);
  if (mode === undefined) problems.push("widget.mode");
  if (providerRender === undefined) problems.push("widget.providerRender");
  const minVerifyingMs =
    raw.minVerifyingMs === undefined
      ? base.minVerifyingMs
      : int(raw.minVerifyingMs, 0, MIN_VERIFYING_MS_MAX);
  if (minVerifyingMs === undefined) problems.push("widget.minVerifyingMs");
  let footer = base.footer;
  if (raw.footer !== undefined) {
    const parsed = parseWidgetFooter(raw.footer);
    problems.push(...parsed.problems);
    footer = parsed.footer;
  }
  if (
    problems.length > before ||
    mode === undefined ||
    providerRender === undefined ||
    minVerifyingMs === undefined
  ) {
    return base;
  }
  return { mode, providerRender, minVerifyingMs, footer };
}

function readWidget(raw: unknown): SiteConfig["widget"] {
  const o = isRecord(raw) ? raw : {};
  const footer = o.footer === undefined ? null : parseWidgetFooter(o.footer);
  return {
    mode: oneOf(WIDGET_MODES, o.mode) ?? DEFAULT_CONFIG.widget.mode,
    providerRender:
      oneOf(PROVIDER_RENDERS, o.providerRender) ?? DEFAULT_CONFIG.widget.providerRender,
    minVerifyingMs:
      int(o.minVerifyingMs, 0, MIN_VERIFYING_MS_MAX) ?? DEFAULT_CONFIG.widget.minVerifyingMs,
    // Un pie guardado inválido (JSON no confiable) no se muestra.
    footer: footer === null || footer.problems.length > 0 ? null : footer.footer,
  };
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
