// Cliente mínimo de las interacciones hospedadas (`/v1/interactions/:id/...`) para UIs propias.
// Patrón: facade con CSRF automático — el token llega en la descripción de la interacción, vive solo
// en memoria y se renueva una vez ante 403. Los errores se reducen a estado + traceId + razones de
// un conjunto cerrado: el cuerpo del servidor nunca se propaga. Sin tokens en JS (flujo BFF).
export type FetchFn = (input: string, init?: RequestInit) => Promise<Response>;

export interface HeadlessOptions {
  /** Origen del auth-server (default: mismo origen). */
  readonly baseUrl?: string;
  readonly fetch?: FetchFn;
}

export type NextStep =
  | { readonly next: "mfa" }
  | { readonly next: "consent" }
  | { readonly next: "resume"; readonly resumeUrl: string }
  | { readonly next: "redirect"; readonly redirectUrl: string };

export type FactorType = "totp" | "email" | "sms" | "webauthn";

export interface InteractionView {
  readonly step: "login" | "mfa" | "enroll" | "consent";
  readonly stepUp: boolean;
  readonly tenant: { readonly slug: string; readonly name: string };
  readonly clientName: string;
  readonly federation: readonly { readonly id: string; readonly name: string }[];
  readonly passkeyLogin: boolean;
}

export interface MfaMethod {
  readonly id: string;
  readonly type: FactorType;
  readonly label: string | null;
  /** Destino enmascarado (nunca el completo). */
  readonly destination: string | null;
}

export interface MfaState {
  readonly stepUp: boolean;
  readonly mustEnroll: boolean;
  readonly methods: readonly MfaMethod[];
  readonly recovery: boolean;
}

/** Error HTTP reducido: estado, traza de soporte y razones cerradas (`[a-z_]{1,40}`). */
export class HeadlessError extends Error {
  constructor(
    readonly status: number,
    readonly traceId?: string,
    readonly reasons: readonly string[] = [],
  ) {
    super(`HTTP ${String(status)}`);
    this.name = "HeadlessError";
  }
}

type Json = Readonly<Record<string, unknown>>;
export const isRecord = (v: unknown): v is Json =>
  typeof v === "object" && v !== null && !Array.isArray(v);
const strings = (v: unknown): v is readonly string[] =>
  Array.isArray(v) && v.every((x) => typeof x === "string");

const FACTOR_TYPES: readonly string[] = ["totp", "email", "sms", "webauthn"];
const TRACE = /^[0-9a-f]{32}$/;
const REASON = /^[a-z_]{1,40}$/;
const CAPTCHA_HEADER = "X-Captcha-Token";

export function parseNext(v: unknown): NextStep | undefined {
  if (!isRecord(v)) return undefined;
  if (v.next === "mfa") return { next: "mfa" };
  if (v.next === "consent") return { next: "consent" };
  if (v.next === "resume" && typeof v.resumeUrl === "string")
    return { next: "resume", resumeUrl: v.resumeUrl };
  if (v.next === "redirect" && typeof v.redirectUrl === "string")
    return { next: "redirect", redirectUrl: v.redirectUrl };
  return undefined;
}

function parseView(v: unknown): { view: InteractionView; csrf: string } | undefined {
  if (!isRecord(v) || !isRecord(v.tenant) || !isRecord(v.client)) return undefined;
  const { step, csrfToken } = v;
  if (step !== "login" && step !== "mfa" && step !== "enroll" && step !== "consent")
    return undefined;
  const { slug, name } = v.tenant;
  if (
    typeof csrfToken !== "string" ||
    typeof slug !== "string" ||
    typeof name !== "string" ||
    typeof v.client.name !== "string"
  )
    return undefined;
  const federation = Array.isArray(v.federation)
    ? (v.federation as unknown[]).flatMap((f) =>
        isRecord(f) && typeof f.id === "string" && typeof f.name === "string"
          ? [{ id: f.id, name: f.name }]
          : [],
      )
    : [];
  return {
    csrf: csrfToken,
    view: {
      step,
      stepUp: v.stepUp === true,
      tenant: { slug, name },
      clientName: v.client.name,
      federation,
      passkeyLogin: v.passkeyLogin === true,
    },
  };
}

function parseMfa(v: unknown): MfaState | undefined {
  if (!isRecord(v) || !Array.isArray(v.methods)) return undefined;
  const methods = (v.methods as unknown[]).flatMap((m): MfaMethod[] =>
    isRecord(m) &&
    typeof m.id === "string" &&
    typeof m.type === "string" &&
    FACTOR_TYPES.includes(m.type)
      ? [
          {
            id: m.id,
            type: m.type as FactorType,
            label: typeof m.label === "string" ? m.label : null,
            destination: typeof m.destination === "string" ? m.destination : null,
          },
        ]
      : [],
  );
  return {
    stepUp: v.stepUp === true,
    mustEnroll: v.mustEnroll === true,
    methods,
    recovery: v.recovery === true,
  };
}

export class InteractionClient {
  readonly #csrf = new Map<string, string>();
  readonly #fetch: FetchFn;
  readonly #base: string;

  constructor(o: HeadlessOptions = {}) {
    this.#fetch = o.fetch ?? ((i, init) => fetch(i, init));
    this.#base = o.baseUrl ?? "";
  }

  async #request(path: string, init: RequestInit): Promise<{ status: number; body: unknown }> {
    let res: Response;
    try {
      res = await this.#fetch(`${this.#base}${path}`, { credentials: "include", ...init });
    } catch {
      throw new HeadlessError(0);
    }
    let body: unknown = null;
    if (res.status !== 204) body = await res.json().catch(() => null);
    if (!res.ok) {
      const trace = isRecord(body) && typeof body.traceId === "string" ? body.traceId : undefined;
      const reasons =
        isRecord(body) && strings(body.reasons) ? body.reasons.filter((r) => REASON.test(r)) : [];
      throw new HeadlessError(
        res.status,
        trace !== undefined && TRACE.test(trace) ? trace : undefined,
        reasons,
      );
    }
    return { status: res.status, body };
  }

  async view(id: string): Promise<InteractionView> {
    const { body } = await this.#request(`/v1/interactions/${encodeURIComponent(id)}`, {
      headers: { Accept: "application/json" },
    });
    const parsed = parseView(body);
    if (parsed === undefined) throw new HeadlessError(502);
    this.#csrf.set(id, parsed.csrf);
    return parsed.view;
  }

  async #post(
    id: string,
    step: string,
    payload: unknown,
    extra: Readonly<Record<string, string>> = {},
  ): Promise<unknown> {
    const send = async (): Promise<unknown> => {
      const csrf = this.#csrf.get(id);
      if (csrf === undefined) await this.view(id);
      const { body } = await this.#request(`/v1/interactions/${encodeURIComponent(id)}/${step}`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Accept: "application/json",
          "X-CSRF-Token": this.#csrf.get(id) ?? "",
          ...extra,
        },
        body: JSON.stringify(payload),
      });
      return body;
    };
    try {
      return await send();
    } catch (e) {
      if (!(e instanceof HeadlessError) || e.status !== 403) throw e;
      this.#csrf.delete(id);
      return send();
    }
  }

  async #next(
    id: string,
    step: string,
    payload: unknown,
    extra?: Readonly<Record<string, string>>,
  ) {
    const next = parseNext(await this.#post(id, step, payload, extra));
    if (next === undefined) throw new HeadlessError(502);
    return next;
  }

  login(id: string, email: string, password: string, captchaToken?: string): Promise<NextStep> {
    return this.#next(
      id,
      "login",
      { email, password },
      captchaToken === undefined ? undefined : { [CAPTCHA_HEADER]: captchaToken },
    );
  }

  federate(id: string, sourceId: string): Promise<NextStep> {
    return this.#next(id, "federate", { sourceId });
  }

  passkeyOptions(id: string): Promise<unknown> {
    return this.#post(id, "passkey/options", {});
  }

  passkeyVerify(id: string, response: unknown): Promise<NextStep> {
    return this.#next(id, "passkey/verify", { response });
  }

  async mfaState(id: string): Promise<MfaState> {
    const { body } = await this.#request(`/v1/interactions/${encodeURIComponent(id)}/mfa`, {
      headers: { Accept: "application/json" },
    });
    const state = parseMfa(body);
    if (state === undefined) throw new HeadlessError(502);
    return state;
  }

  async sendOtp(id: string, factorId: string): Promise<void> {
    await this.#post(id, "mfa/otp/send", { factorId });
  }

  verifyMfa(
    id: string,
    method: "totp" | "otp" | "recovery",
    code: string,
    factorId?: string,
  ): Promise<NextStep> {
    return this.#next(id, "mfa/verify", {
      method,
      code,
      ...(factorId === undefined ? {} : { factorId }),
    });
  }

  webauthnOptions(id: string): Promise<unknown> {
    return this.#post(id, "mfa/webauthn/options", {});
  }

  webauthnVerify(id: string, response: unknown): Promise<NextStep> {
    return this.#next(id, "mfa/webauthn/verify", { response });
  }
}
