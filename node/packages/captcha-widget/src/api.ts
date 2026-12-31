// Cliente HTTP del flujo (issue -> solve -> redeem). Corre en el iframe, mismo origen que el
// servidor de captcha: no hay CORS ni credenciales. Toda respuesta se valida antes de usarla.
const isObject = (v: unknown): v is Readonly<Record<string, unknown>> =>
  typeof v === "object" && v !== null && !Array.isArray(v);

export interface Challenge {
  readonly challenge: string;
  /** `bypass`: sitio suspendido con kill switch; se responde `{}` y no hay nada que resolver. */
  readonly kind: "pow" | "arithmetic" | "riddle" | "slider" | "gateway" | "bypass";
  readonly level: number;
  readonly expiresAt: number;
  readonly params: Readonly<Record<string, unknown>>;
  /** `click`: el servidor exige la casilla antes de resolver (claim del desafío firmado). */
  readonly interaction?: "click" | "auto";
}

/** Señales de interacción que el servidor valida por rango y suma al riesgo (nunca confía en ellas). */
export interface InteractionSignals {
  readonly interacted: boolean;
  readonly clickDelayMs?: number;
  readonly pointerMoves?: number;
  readonly webdriver: boolean;
  readonly solveMs?: number;
}

export type SolveResponse =
  | { readonly success: true; readonly ticket: string }
  | { readonly success: false; readonly next?: Challenge };

/** `navigator.webdriver` (puede faltar en entornos que no lo definen). */
export const isWebdriver = (): boolean =>
  typeof navigator !== "undefined" && (navigator as { webdriver?: unknown }).webdriver === true;

/** Respuesta HTTP no exitosa. `retryAfterSeconds` sale de `Retry-After` (429), acotado a 1..3600. */
export class HttpError extends Error {
  constructor(
    readonly status: number,
    readonly retryAfterSeconds?: number,
  ) {
    super(`http-${String(status)}`);
    this.name = "HttpError";
  }
}

const RETRY_AFTER_MAX_SECONDS = 3600;
const RETRY_AFTER_DEFAULT_SECONDS = 60;

/** `Retry-After` en segundos (delta); ausente o ilegible: un minuto. Nunca más de una hora. */
export function parseRetryAfter(raw: string | null): number {
  const n = raw !== null && /^\d{1,6}$/.test(raw.trim()) ? Number(raw.trim()) : Number.NaN;
  if (!Number.isFinite(n)) return RETRY_AFTER_DEFAULT_SECONDS;
  return Math.min(RETRY_AFTER_MAX_SECONDS, Math.max(1, n));
}

export class CaptchaApi {
  constructor(
    private readonly base: string,
    private readonly sitekey: string,
  ) {}

  private async post(path: string, body: Readonly<Record<string, unknown>>): Promise<unknown> {
    const res = await fetch(`${this.base}/captcha/v1/${path}`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ sitekey: this.sitekey, ...body }),
      credentials: "omit",
      referrerPolicy: "no-referrer",
    });
    if (!res.ok) {
      throw new HttpError(
        res.status,
        res.status === 429 ? parseRetryAfter(res.headers.get("retry-after")) : undefined,
      );
    }
    return res.json();
  }

  async issue(
    host: string,
    action: string,
    /** Idioma base (`es`); `undefined` no lo envía y rige el `defaultLocale` del sitio. */
    locale: string | undefined,
    hp: string,
    cdata?: string,
  ): Promise<Challenge> {
    return parseChallenge(
      await this.post("issue", {
        host,
        action,
        ...(locale === undefined ? {} : { locale }),
        hp,
        ...(cdata === undefined ? {} : { cdata }),
      }),
    );
  }

  async solve(challenge: string, answer: unknown, hp: string): Promise<SolveResponse> {
    const r = await this.post("solve", { challenge, answer, hp });
    if (!isObject(r)) throw new Error("bad-response");
    if (r.success === true && typeof r.ticket === "string")
      return { success: true, ticket: r.ticket };
    return r.next === undefined
      ? { success: false }
      : { success: false, next: parseChallenge(r.next) };
  }

  async redeem(
    ticket: string,
    signals?: InteractionSignals,
  ): Promise<{ token: string; expiresAt: number }> {
    const r = await this.post("redeem", signals === undefined ? { ticket } : { ticket, signals });
    if (!isObject(r) || typeof r.token !== "string" || typeof r.expiresAt !== "number") {
      throw new Error("bad-response");
    }
    return { token: r.token, expiresAt: r.expiresAt };
  }
}

const KINDS = ["pow", "arithmetic", "riddle", "slider", "gateway", "bypass"] as const;

export function parseChallenge(r: unknown): Challenge {
  if (
    !isObject(r) ||
    typeof r.challenge !== "string" ||
    typeof r.level !== "number" ||
    typeof r.expiresAt !== "number" ||
    !isObject(r.params) ||
    !(KINDS as readonly unknown[]).includes(r.kind)
  ) {
    throw new Error("bad-response");
  }
  return {
    challenge: r.challenge,
    kind: r.kind as Challenge["kind"],
    level: r.level,
    expiresAt: r.expiresAt,
    params: r.params,
    interaction: r.interaction === "click" ? "click" : "auto",
  };
}
