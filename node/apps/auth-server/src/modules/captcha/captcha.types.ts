// Tipos compartidos del motor de captcha. Patrón: uniones discriminadas y contratos pequeños
// (strategy `ChallengeKind`, adapter `GatewayAdapter`) para que cada tipo de desafío sea un plugin.
export const LOCAL_KINDS = ["pow", "arithmetic", "riddle", "slider"] as const;
export type LocalKindId = (typeof LOCAL_KINDS)[number];
export type KindId = LocalKindId | "gateway";

export const GATEWAY_PROVIDERS = ["turnstile", "hcaptcha", "recaptcha"] as const;
export type GatewayProviderId = (typeof GATEWAY_PROVIDERS)[number];

export const ACTION_RE = /^[a-z][a-z0-9_-]{0,31}$/;
export const DEFAULT_ACTION = "default";

export type JsonPrimitive = string | number | boolean | null;
export type JsonValue =
  JsonPrimitive | readonly JsonValue[] | { readonly [key: string]: JsonValue };
export type JsonRecord = { readonly [key: string]: JsonValue };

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
  /** Si el proveedor no responde, se permite caer al motor local. */
  readonly failover: boolean;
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
  readonly scoring: { readonly perFailure: number };
  readonly defaultLocale: string;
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
