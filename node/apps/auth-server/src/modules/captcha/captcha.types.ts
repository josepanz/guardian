// Tipos compartidos del motor de captcha. Patrón: uniones discriminadas y contratos pequeños
// (strategy `ChallengeKind`, adapter `GatewayAdapter`) para que cada tipo de desafío sea un plugin.
export const LOCAL_KINDS = ["pow", "arithmetic", "riddle", "slider"] as const;
export type LocalKindId = (typeof LOCAL_KINDS)[number];
export type KindId = LocalKindId | "gateway";

export const GATEWAY_PROVIDERS = ["turnstile", "hcaptcha", "recaptcha"] as const;
export type GatewayProviderId = (typeof GATEWAY_PROVIDERS)[number];

export const CLICK_MODES = ["never", "always", "risk"] as const;
export type ClickMode = (typeof CLICK_MODES)[number];
export const WIDGET_MODES = ["managed", "non_interactive", "invisible"] as const;
export type WidgetMode = (typeof WIDGET_MODES)[number];
export const ON_SUSPENDED = ["reject", "bypass"] as const;
export type OnSuspended = (typeof ON_SUSPENDED)[number];
/** Dónde dibuja el widget al proveedor externo: en el iframe (`frame`) o en la página (`host`). */
export const PROVIDER_RENDERS = ["frame", "host"] as const;
export type ProviderRender = (typeof PROVIDER_RENDERS)[number];
/** Apariencia del widget del proveedor externo (la interpreta el widget). */
export const GATEWAY_APPEARANCES = ["always", "interaction-only", "execute"] as const;
export type GatewayAppearance = (typeof GATEWAY_APPEARANCES)[number];
/** `cdata` del integrador: hasta 255 caracteres de un conjunto seguro. */
export const CDATA_RE = /^[A-Za-z0-9_.:+/=-]{1,255}$/;
/** Nivel que reporta un sitio suspendido con `onSuspended: bypass` (no es un escalón de la escalera). */
export const BYPASS_KIND = "bypass";

/**
 * Convención del modo gateway: el widget renderiza el proveedor con esta `action` fija y `cdata` =
 * id del desafío (solo Turnstile los admite y los devuelve). El servidor los exige si el proveedor
 * los devuelve en el siteverify.
 */
export const GATEWAY_ACTION = "guardian-captcha";
/** Por defecto reCAPTCHA v3 se acepta desde este puntaje (0..1). */
export const DEFAULT_GATEWAY_MIN_SCORE = 0.5;
/** Bits extra de PoW del desafío local endurecido que sigue a un fallo del proveedor en el navegador. */
export const DEFAULT_CLIENT_FAILOVER_EXTRA_BITS = 2;

/** Motivos con los que el widget informa que el proveedor externo falló en el navegador. */
export const PROVIDER_FAILURES = [
  "turnstile-load-failed",
  "hcaptcha-load-failed",
  "recaptcha-load-failed",
  "provider-error",
  "provider-expired",
  "host-unavailable",
] as const;
export type ProviderFailure = (typeof PROVIDER_FAILURES)[number];
export const isProviderFailure = (v: unknown): v is ProviderFailure =>
  (PROVIDER_FAILURES as readonly unknown[]).includes(v);

export const ACTION_RE = /^[a-z][a-z0-9_-]{0,31}$/;
export const DEFAULT_ACTION = "default";

export type JsonPrimitive = string | number | boolean | null;
/** Objeto plano de primitivos: lo que un desafío expone (`params`) y recuerda (`state`). */
export type JsonRecord = Readonly<Record<string, JsonPrimitive>>;

export const isRecord = (v: unknown): v is Readonly<Record<string, unknown>> =>
  typeof v === "object" && v !== null && !Array.isArray(v);

export function isKindId(v: unknown): v is KindId {
  return v === "gateway" || (LOCAL_KINDS as readonly unknown[]).includes(v);
}

export function isGatewayProvider(v: unknown): v is GatewayProviderId {
  return (GATEWAY_PROVIDERS as readonly unknown[]).includes(v);
}

/** Un peldaño de la escalera de riesgo: desde `minScore` (0..100) se usa `kind`. */
export interface LadderStep {
  readonly minScore: number;
  readonly kind: KindId;
}

/** Entrada del banco de adivinanzas: la respuesta se guarda solo como HMAC con clave. */
export interface RiddleEntry {
  readonly id: string;
  /** Texto por idioma (`es`, `en`...). */
  readonly prompts: Readonly<Record<string, string>>;
  readonly answerMacs: readonly string[];
}

export interface GatewaySiteConfig {
  readonly provider: GatewayProviderId;
  /** Sitekey pública del proveedor (la secreta va cifrada en `captcha_site.gateway_secret`). */
  readonly siteKey: string;
  /** Si el proveedor no responde (o falla en el navegador), se permite caer al motor local. */
  readonly failover: boolean;
  /** reCAPTCHA v3: puntaje mínimo (0..1) cuando el proveedor lo devuelve. */
  readonly minScore: number;
  /** Bits extra de PoW del desafío local endurecido tras un fallo del proveedor en el navegador. */
  readonly clientFailoverExtraBits: number;
  /** Ausente: el widget usa la apariencia por defecto del proveedor. */
  readonly appearance?: GatewayAppearance;
}

/** Límite OPCIONAL por sitio e IP (por minuto). Sin valor, rige solo el límite global. */
export interface RateLimitConfig {
  readonly issuePerMinute?: number;
  readonly redeemPerMinute?: number;
  readonly siteverifyPerMinute?: number;
}

/**
 * Escalada por volumen (por sitio e IP, ventana fija). La PoW es COSTO, no prueba de humanidad: un bot
 * que resuelve nunca falla, así que el puntaje por fallos no lo escala; el volumen sí. `null` en
 * `requireGatewayAt`/`blockAt` = apagado.
 */
export interface EscalationConfig {
  readonly enabled: boolean;
  /** Ventana fija del contador (segundos). */
  readonly windowSeconds: number;
  /** Cada N pasos del flujo (issue, solve, redeem) la IP sube un escalón de la escalera. */
  readonly everyAttempts: number;
  /** Bits de PoW extra por tramo mientras el escalón sea `pow` (tope absoluto 24). */
  readonly powBitsPerStep: number;
  /** Desde este volumen se exige el gateway (si el sitio lo tiene). */
  readonly requireGatewayAt: number | null;
  /** Desde este volumen issue/solve/redeem responden 429. Sin default: apagado. */
  readonly blockAt: number | null;
  /** Usos de failover del cliente (proveedor caído declarado por el navegador) por ventana. */
  readonly failoverQuota: number;
}

/** Datos del cliente en claro en los eventos: encendido por defecto; son datos personales. */
export interface EventsConfig {
  readonly storeClientIp: boolean;
  readonly storeUserAgent: boolean;
  /** Retención de los eventos del sitio; la purga aplica el menor entre esto y el tope global. */
  readonly retentionDays?: number;
}

/** Pesos (0..100) que suma cada señal al puntaje de riesgo; 0 la apaga. */
export interface ScoringConfig {
  readonly perFailure: number;
  readonly webdriver: number;
  readonly clickSkipped: number;
  readonly clickTooFast: number;
  readonly noPointerMoves: number;
  readonly solveTooFast: number;
}

/** Pie opcional del widget: texto plano y, opcionalmente, un enlace `https`. */
export interface WidgetFooter {
  readonly text: string;
  readonly linkText?: string;
  readonly linkUrl?: string;
}

export interface WidgetConfig {
  readonly mode: WidgetMode;
  readonly providerRender: ProviderRender;
  /** Tiempo mínimo visible del estado "verificando" (0..3000 ms). */
  readonly minVerifyingMs: number;
  /** Pie bajo la tarjeta del widget (`null`: sin pie). */
  readonly footer: WidgetFooter | null;
}

export interface SiteConfig {
  readonly ladder: readonly LadderStep[];
  readonly powBits: { readonly min: number; readonly max: number };
  readonly riddles: readonly RiddleEntry[];
  /** Acciones del tenant que exigen captcha (`login`, `register`, `reset`). */
  readonly enforcedActions: readonly string[];
  /** Liga el desafío y el token a la IP del cliente (GCT-1 `ipH`). */
  readonly bindIp: boolean;
  readonly gateway?: GatewaySiteConfig;
  readonly slider: { readonly tolerancePx: number; readonly trackWidth: number };
  /** Tiempo mínimo de resolución por tipo (señal de timing, siempre activa). */
  readonly minSolveMs: Readonly<Record<LocalKindId, number>>;
  readonly scoring: ScoringConfig;
  /** Casilla "No soy un robot": cuándo se exige un click antes de arrancar el desafío. */
  readonly interaction: { readonly clickMode: ClickMode; readonly riskThreshold: number };
  /**
   * Modo por defecto del widget (el cliente puede pedir otro compatible desde sus opciones), dónde
   * se dibuja el proveedor, tiempo mínimo visible del estado "verificando" y pie opcional.
   */
  readonly widget: WidgetConfig;
  /** Qué hace el sitio mientras está suspendido: rechazar (default) o dejar pasar (kill switch). */
  readonly onSuspended: OnSuspended;
  readonly defaultLocale: string;
  readonly rateLimit: RateLimitConfig;
  readonly escalation: EscalationConfig;
  readonly events: EventsConfig;
}

/** Resultado de verificar la respuesta de un desafío. */
export type SolveOutcome =
  | { readonly ok: true }
  | { readonly ok: false; readonly reason: "wrong" | "invalid" | "too_fast" | "honeypot" };

export interface KindServices {
  /** HMAC con clave (por sitio) de una respuesta ligada al `cid` del desafío. */
  readonly answerMac: (cid: string, answer: string) => string;
  /** HMAC con clave (por sitio) de la respuesta de una adivinanza del banco. */
  readonly riddleMac: (riddleId: string, normalizedAnswer: string) => string;
}

export interface IssueContext {
  readonly cid: string;
  readonly config: SiteConfig;
  readonly locale: string;
  /** Puntaje de riesgo 0..100 que motivó este nivel. */
  readonly score: number;
  readonly services: KindServices;
}

export interface IssuedChallenge {
  /** Lo que ve el cliente. */
  readonly params: JsonRecord;
  /** Lo que el servidor recuerda (viaja firmado, nunca con una respuesta en claro). */
  readonly state: JsonRecord;
}

export interface VerifyContext {
  readonly cid: string;
  readonly state: Readonly<Record<string, unknown>>;
  readonly answer: unknown;
  readonly elapsedMs: number;
  readonly config: SiteConfig;
  readonly services: KindServices;
}

/** Plugin de un tipo de desafío local. Toda respuesta se verifica en el servidor. */
export interface ChallengeKind {
  readonly id: LocalKindId;
  /** `false` si el sitio no tiene lo necesario (p. ej. banco de adivinanzas vacío). */
  isAvailable(config: SiteConfig): boolean;
  issue(ctx: IssueContext): IssuedChallenge;
  verify(ctx: VerifyContext): SolveOutcome;
}
