// Modelo del editor de configuración del captcha. Patrón: funciones puras — el formulario se
// precarga de la config que devuelve el servidor, y de él se derivan las SECCIONES a enviar (solo
// las que cambiaron). Las respuestas de las adivinanzas son de solo escritura: el servidor nunca las
// devuelve (solo su cantidad y referencias opacas `r1..rN`); acá solo existen mientras se escriben.
import {
  bool,
  isRecord,
  num,
  numOrNull,
  obj,
  str,
  strOrNull,
  strings,
  type Json,
  type Parser,
} from "../api/parse";

export const LOCAL_KINDS = ["pow", "arithmetic", "riddle", "slider"] as const;
export const KINDS = [...LOCAL_KINDS, "gateway"] as const;
export const PROVIDERS = ["turnstile", "hcaptcha", "recaptcha"] as const;
/** Idiomas con campo propio; los demás que traiga el servidor se preservan sin editarse. */
export const PROMPT_LANGS = ["es", "en", "pt"] as const;
export const ANSWERS_MAX = 10;
export const CLICK_MODES = ["never", "always", "risk"] as const;
export const WIDGET_MODES = ["managed", "non_interactive", "invisible"] as const;
export const PROVIDER_RENDERS = ["frame", "host"] as const;
/** Vacío = el valor por defecto del proveedor. */
export const APPEARANCES = ["", "always", "interaction-only", "execute"] as const;
export const ON_SUSPENDED = ["reject", "bypass"] as const;
/** Pesos de las señales de interacción (el servidor los vuelve a validar, 0 a 100). */
export const SIGNAL_WEIGHTS = [
  "webdriver",
  "clickSkipped",
  "clickTooFast",
  "noPointerMoves",
  "solveTooFast",
] as const;
export const DEFAULT_WEIGHTS: Readonly<Record<string, string>> = {
  webdriver: "40",
  clickSkipped: "30",
  clickTooFast: "20",
  noPointerMoves: "10",
  solveTooFast: "15",
};
const RIDDLE_ID_RE = /^[a-z0-9][a-z0-9_-]{0,31}$/;
const ACTION_RE = /^[a-z][a-z0-9_-]{0,31}$/;
const LOCALE_RE = /^[a-z]{2}$/;

export interface SiteDetail {
  readonly id: string;
  readonly name: string;
  readonly siteKey: string;
  readonly allowedHosts: readonly string[];
  readonly status: string;
  readonly version: number;
  readonly hasGatewaySecret: boolean;
  /** Verificados / emitidos de las últimas 24 h (0..1); `null` sin emisiones. */
  readonly verifiedRate: number | null;
  /** Fecha de alta (`null` si el servidor no la informa). */
  readonly createdAt: string | null;
  readonly config: Json;
}
const orDefault =
  <T>(p: Parser<T>, fallback: T): Parser<T> =>
  (v) =>
    p(v) ?? fallback;
export const siteDetail: Parser<SiteDetail> = obj<SiteDetail>({
  id: str,
  name: str,
  siteKey: orDefault(str, ""),
  allowedHosts: orDefault(strings, []),
  status: orDefault(str, "active"),
  version: num,
  hasGatewaySecret: bool,
  verifiedRate: orDefault(numOrNull, null),
  createdAt: orDefault(strOrNull, null),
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
  /** Pesos por señal de interacción (`SIGNAL_WEIGHTS`). */
  readonly weights: Readonly<Record<string, string>>;
  readonly clickMode: string;
  readonly riskThreshold: string;
  readonly widgetMode: string;
  readonly providerRender: string;
  /** Tiempo mínimo visible de "verificando" (0..3000 ms). */
  readonly minVerifyingMs: string;
  /** Pie del widget: texto vacío = sin pie; el enlace va completo (texto y URL https) o vacío. */
  readonly footerText: string;
  readonly footerLinkText: string;
  readonly footerLinkUrl: string;
  readonly gatewayAppearance: string;
  readonly onSuspended: string;
  readonly enforced: string;
  readonly bindIp: boolean;
  readonly defaultLocale: string;
  readonly gatewayProvider: string;
  readonly gatewaySiteKey: string;
  readonly gatewayFailover: boolean;
  /** reCAPTCHA v3: puntaje mínimo (0 a 1) y bits extra del failover endurecido (0 a 8). */
  readonly gatewayMinScore: string;
  readonly gatewayExtraBits: string;
  /** Límite de tasa por sitio e IP: vacío = sin límite propio. */
  readonly rateIssue: string;
  readonly rateRedeem: string;
  readonly rateSiteverify: string;
  /** Escalada por volumen. Vacío en `escRequireGateway`/`escBlockAt` = apagado (null). */
  readonly escEnabled: boolean;
  readonly escWindow: string;
  readonly escEvery: string;
  readonly escPowBits: string;
  readonly escRequireGateway: string;
  readonly escBlockAt: string;
  readonly escFailoverQuota: string;
  /** Datos del cliente en claro en los eventos (encendidos por defecto) y retención propia. */
  readonly storeIp: boolean;
  readonly storeUa: boolean;
  readonly eventsRetention: string;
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
  const rate = rec(config.rateLimit);
  const events = rec(config.events);
  const esc = rec(config.escalation);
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
    weights: Object.fromEntries(
      SIGNAL_WEIGHTS.map((k) => [k, asText(rec(config.scoring)[k], DEFAULT_WEIGHTS[k] ?? "0")]),
    ),
    clickMode: asText(rec(config.interaction).clickMode, "never"),
    riskThreshold: asText(rec(config.interaction).riskThreshold, "35"),
    widgetMode: asText(rec(config.widget).mode, "managed"),
    providerRender: asText(rec(config.widget).providerRender, "frame"),
    minVerifyingMs: asText(rec(config.widget).minVerifyingMs, "800"),
    footerText: asText(rec(rec(config.widget).footer).text, ""),
    footerLinkText: asText(rec(rec(config.widget).footer).linkText, ""),
    footerLinkUrl: asText(rec(rec(config.widget).footer).linkUrl, ""),
    gatewayAppearance: asText(gateway.appearance, ""),
    onSuspended: asText(config.onSuspended, "reject"),
    enforced: Array.isArray(config.enforcedActions)
      ? (config.enforcedActions as unknown[]).filter((a) => typeof a === "string").join(", ")
      : "",
    bindIp: config.bindIp === true,
    defaultLocale: asText(config.defaultLocale, "es"),
    gatewayProvider: asText(gateway.provider, PROVIDERS[0]),
    gatewaySiteKey: asText(gateway.siteKey, ""),
    gatewayFailover: gateway.failover === true,
    gatewayMinScore: asText(gateway.minScore, "0.5"),
    gatewayExtraBits: asText(gateway.clientFailoverExtraBits, "2"),
    rateIssue: asText(rate.issuePerMinute, ""),
    rateRedeem: asText(rate.redeemPerMinute, ""),
    rateSiteverify: asText(rate.siteverifyPerMinute, ""),
    escEnabled: esc.enabled !== false,
    escWindow: asText(esc.windowSeconds, "600"),
    escEvery: asText(esc.everyAttempts, "10"),
    escPowBits: asText(esc.powBitsPerStep, "2"),
    // ausente = default del servidor (20); null explícito = nunca forzar
    escRequireGateway: esc.requireGatewayAt === null ? "" : asText(esc.requireGatewayAt, "20"),
    escBlockAt: asText(esc.blockAt, ""),
    escFailoverQuota: asText(esc.failoverQuota, "2"),
    storeIp: events.storeClientIp !== false,
    storeUa: events.storeUserAgent !== false,
    eventsRetention: asText(events.retentionDays, ""),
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

/** Puntaje 0 a 1 (`0`, `0.5`, `1`, `1.0`); `undefined` si no es un decimal de ese rango. */
const scoreOf = (text: string): number | undefined => {
  const t = text.trim().replace(",", ".");
  return /^(?:0(?:\.\d{1,4})?|1(?:\.0{1,4})?)$/.test(t) ? Number(t) : undefined;
};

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

export const MIN_VERIFYING_MAX = 3000;
// Texto plano del pie: sin caracteres de control ni `<`/`>` (mismo criterio que el servidor).
const FOOTER_FORBIDDEN = /[\u0000-\u001f\u007f<>]/;

/** URL del enlace del pie: `https`, sin credenciales, hasta 300 caracteres. */
function footerUrlOk(v: string): boolean {
  if (v.length > 300) return false;
  try {
    const u = new URL(v);
    return u.protocol === "https:" && u.hostname !== "" && u.username === "" && u.password === "";
  } catch {
    return false;
  }
}

/** Pie del widget desde el formulario: `null` sin texto; `undefined` si hay errores (ya anotados). */
function footerOf(
  form: Pick<FormState, "footerText" | "footerLinkText" | "footerLinkUrl">,
  bad: (code: string) => void,
): Readonly<Record<string, string>> | null | undefined {
  const text = form.footerText.trim();
  const linkText = form.footerLinkText.trim();
  const linkUrl = form.footerLinkUrl.trim();
  if (text === "" && linkText === "" && linkUrl === "") return null;
  const codes: string[] = [];
  if (text === "" || text.length > 60 || FOOTER_FORBIDDEN.test(text))
    codes.push("widget.footer.text");
  if (linkText.length > 30 || FOOTER_FORBIDDEN.test(linkText)) codes.push("widget.footer.linkText");
  if (linkUrl !== "" && !footerUrlOk(linkUrl)) codes.push("widget.footer.linkUrl");
  if ((linkText === "") !== (linkUrl === "")) codes.push("widget.footer.link");
  codes.forEach(bad);
  if (codes.length > 0) return undefined;
  return linkText === "" ? { text } : { text, linkText, linkUrl };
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
  const scoring: Record<string, number> = {};
  if (perFailure === undefined || perFailure < 1 || perFailure > 100) bad("scoring.perFailure");
  else scoring.perFailure = perFailure;
  for (const k of SIGNAL_WEIGHTS) {
    const v = intOf(form.weights[k] ?? "");
    if (v === undefined || v < 0 || v > 100) bad(`scoring.${k}`);
    else scoring[k] = v;
  }
  if (Object.keys(scoring).length === SIGNAL_WEIGHTS.length + 1) values.scoring = scoring;
  const threshold = intOf(form.riskThreshold);
  if (!(CLICK_MODES as readonly string[]).includes(form.clickMode)) bad("interaction.clickMode");
  else if (threshold === undefined || threshold < 0 || threshold > 100) {
    bad("interaction.riskThreshold");
  } else values.interaction = { clickMode: form.clickMode, riskThreshold: threshold };
  const minVerifying = intOf(form.minVerifyingMs);
  const footer = footerOf(form, bad);
  if (!(WIDGET_MODES as readonly string[]).includes(form.widgetMode)) bad("widget.mode");
  else if (!(PROVIDER_RENDERS as readonly string[]).includes(form.providerRender))
    bad("widget.providerRender");
  else if (minVerifying === undefined || minVerifying < 0 || minVerifying > MIN_VERIFYING_MAX)
    bad("widget.minVerifyingMs");
  else if (footer !== undefined) {
    values.widget = {
      mode: form.widgetMode,
      providerRender: form.providerRender,
      minVerifyingMs: minVerifying,
      footer,
    };
  }
  if (!(ON_SUSPENDED as readonly string[]).includes(form.onSuspended)) bad("onSuspended.invalid");
  else values.onSuspended = form.onSuspended;
  const actions = form.enforced.split(/[\s,]+/).filter((a) => a !== "");
  if (actions.every((a) => ACTION_RE.test(a))) values.enforcedActions = actions;
  else bad("enforcedActions.invalid");
  values.bindIp = form.bindIp;
  if (LOCALE_RE.test(form.defaultLocale)) values.defaultLocale = form.defaultLocale;
  else bad("defaultLocale.invalid");
  if (form.gatewaySiteKey.trim() !== "") {
    const minScore = scoreOf(form.gatewayMinScore);
    const extraBits = intOf(form.gatewayExtraBits);
    if (minScore === undefined) bad("gateway.minScore");
    if (extraBits === undefined || extraBits < 0 || extraBits > 8) {
      bad("gateway.clientFailoverExtraBits");
    }
    values.gateway = {
      provider: form.gatewayProvider,
      siteKey: form.gatewaySiteKey.trim(),
      failover: form.gatewayFailover,
      ...(form.gatewayAppearance === "" ? {} : { appearance: form.gatewayAppearance }),
      ...(minScore === undefined ? {} : { minScore }),
      ...(extraBits === undefined ? {} : { clientFailoverExtraBits: extraBits }),
    };
  }
  const rateLimit: Record<string, number> = {};
  for (const [field, key] of [
    [form.rateIssue, "issuePerMinute"],
    [form.rateRedeem, "redeemPerMinute"],
    [form.rateSiteverify, "siteverifyPerMinute"],
  ] as const) {
    if (field.trim() === "") continue;
    const v = intOf(field);
    if (v === undefined || v < 1 || v > 100_000) bad(`rateLimit.${key}`);
    else rateLimit[key] = v;
  }
  values.rateLimit = rateLimit;
  const escRange = (text: string, key: string, lo: number, hi: number): number | undefined => {
    const v = intOf(text);
    if (v === undefined || v < lo || v > hi) {
      bad(`escalation.${key}`);
      return undefined;
    }
    return v;
  };
  const escWindow = escRange(form.escWindow, "windowSeconds", 60, 3600);
  const escEvery = escRange(form.escEvery, "everyAttempts", 2, 1000);
  const escPow = escRange(form.escPowBits, "powBitsPerStep", 0, 8);
  const escQuota = escRange(form.escFailoverQuota, "failoverQuota", 0, 20);
  const escGateway =
    form.escRequireGateway.trim() === ""
      ? null
      : escRange(form.escRequireGateway, "requireGatewayAt", 1, 100_000);
  const escBlock =
    form.escBlockAt.trim() === "" ? null : escRange(form.escBlockAt, "blockAt", 1, 100_000);
  if (escGateway !== undefined && escBlock !== undefined) {
    if (escGateway !== null && escBlock !== null && escBlock <= escGateway)
      bad("escalation.blockAt");
  }
  if (
    escWindow !== undefined &&
    escEvery !== undefined &&
    escPow !== undefined &&
    escQuota !== undefined &&
    escGateway !== undefined &&
    escBlock !== undefined
  ) {
    values.escalation = {
      enabled: form.escEnabled,
      windowSeconds: escWindow,
      everyAttempts: escEvery,
      powBitsPerStep: escPow,
      requireGatewayAt: escGateway,
      blockAt: escBlock,
      failoverQuota: escQuota,
    };
  }
  const retention = form.eventsRetention.trim() === "" ? undefined : intOf(form.eventsRetention);
  if (
    form.eventsRetention.trim() !== "" &&
    (retention === undefined || retention < 1 || retention > 365)
  ) {
    bad("events.retentionDays");
  }
  values.events = {
    storeClientIp: form.storeIp,
    storeUserAgent: form.storeUa,
    ...(retention === undefined ? {} : { retentionDays: retention }),
  };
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

/** Acciones que exige el propio guardian y que resuelve su login-ui (espejo del servidor). */
export const LOGIN_UI_ACTIONS = ["login", "register", "reset"] as const;

/** Mismo criterio que el servidor: hostname exacto o `*.dominio` (nunca el apex). */
function hostAllowed(host: string, patterns: readonly string[]): boolean {
  const h = host.toLowerCase();
  return patterns.some((p) =>
    p.startsWith("*.") ? h.endsWith(p.slice(1)) && h.length > p.length - 1 : h === p,
  );
}

/**
 * Avisos del resguardo del login propio, ANTES de guardar (el servidor es quien rechaza, con los
 * mismos códigos). Con `login`, `register` o `reset` exigidos el sitio lo usa la login-ui de
 * guardian: el proveedor no puede dibujarse en la página host y los hostnames deben admitir el host
 * de la login-ui. La consola no siempre conoce ese host: sin `loginUiHost` se devuelve el
 * recordatorio `enforcedActions.loginUiHostCheck` en lugar de la comprobación.
 */
export function loginUiWarnings(
  form: Pick<FormState, "enforced" | "providerRender">,
  hostnames: readonly string[],
  loginUiHost?: string,
): string[] {
  const actions = form.enforced.split(/[\s,]+/).filter((a) => a !== "");
  if (!actions.some((a) => (LOGIN_UI_ACTIONS as readonly string[]).includes(a))) return [];
  const out: string[] = [];
  if (loginUiHost === undefined) out.push("enforcedActions.loginUiHostCheck");
  else if (!hostAllowed(loginUiHost, hostnames)) out.push("enforcedActions.loginUiHostNotAllowed");
  if (form.providerRender === "host") out.push("enforcedActions.providerRenderHost");
  return out;
}
