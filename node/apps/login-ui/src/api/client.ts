// Cliente HTTP de login-ui hacia el auth-server (mismo origen, patrón BFF). Patrón: facade con
// CSRF automático — el token CSRF llega en la descripción de la interacción, se guarda SOLO en
// memoria y se adjunta solo a cada POST; si el servidor responde 403 se renueva una vez y se
// reintenta. Nunca se guardan tokens ni se lee `localStorage`: la UI no ve códigos de
// autorización, secretos ni access tokens (el final del flujo es una navegación del navegador).
export interface InteractionView {
  readonly step: "login" | "consent";
  readonly tenant: { readonly slug: string; readonly name: string };
  readonly client: { readonly name: string };
  readonly scopes: readonly string[];
  readonly csrfToken: string;
  /** Fuentes de federación habilitadas (botones "continuar con..."). */
  readonly federation: readonly { readonly id: string; readonly name: string }[];
}

export type NextStep =
  | { readonly next: "consent" }
  | { readonly next: "resume"; readonly resumeUrl: string }
  | { readonly next: "redirect"; readonly redirectUrl: string };

export interface Branding {
  readonly slug: string;
  readonly name: string;
  readonly logoUrl?: string;
  readonly primaryColor?: string;
  readonly accentColor?: string;
  readonly texts?: Readonly<Record<string, Readonly<Record<string, string>>>>;
}

/** Error HTTP genérico: solo estado y `traceId` de soporte; nunca el cuerpo del servidor. */
export class ApiError extends Error {
  constructor(
    readonly status: number,
    readonly traceId?: string,
    /** Razones de política de contraseña (conjunto cerrado del servidor), si las hay. */
    readonly reasons: readonly string[] = [],
  ) {
    super(`HTTP ${String(status)}`);
    this.name = "ApiError";
  }
}

type Json = Readonly<Record<string, unknown>>;

function isRecord(v: unknown): v is Json {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

function strings(v: unknown): v is readonly string[] {
  return Array.isArray(v) && v.every((x) => typeof x === "string");
}

function parseView(v: unknown): InteractionView | undefined {
  if (!isRecord(v) || !isRecord(v.tenant) || !isRecord(v.client)) return undefined;
  const { step, csrfToken, scopes } = v;
  const { slug, name } = v.tenant;
  if (step !== "login" && step !== "consent") return undefined;
  if (typeof csrfToken !== "string" || !strings(scopes)) return undefined;
  if (typeof slug !== "string" || typeof name !== "string" || typeof v.client.name !== "string") {
    return undefined;
  }
  const federation = Array.isArray(v.federation)
    ? (v.federation as unknown[]).flatMap((f) =>
        isRecord(f) && typeof f.id === "string" && typeof f.name === "string"
          ? [{ id: f.id, name: f.name }]
          : [],
      )
    : [];
  return {
    step,
    csrfToken,
    scopes,
    tenant: { slug, name },
    client: { name: v.client.name },
    federation,
  };
}

function parseNext(v: unknown): NextStep | undefined {
  if (!isRecord(v)) return undefined;
  if (v.next === "consent") return { next: "consent" };
  if (v.next === "resume" && typeof v.resumeUrl === "string") {
    return { next: "resume", resumeUrl: v.resumeUrl };
  }
  if (v.next === "redirect" && typeof v.redirectUrl === "string") {
    return { next: "redirect", redirectUrl: v.redirectUrl };
  }
  return undefined;
}

function parseBranding(v: unknown): Branding | undefined {
  if (!isRecord(v) || typeof v.slug !== "string" || typeof v.name !== "string") return undefined;
  const texts: Record<string, Record<string, string>> = {};
  if (isRecord(v.texts)) {
    for (const [lang, bundle] of Object.entries(v.texts)) {
      if (!isRecord(bundle)) continue;
      texts[lang] = Object.fromEntries(
        Object.entries(bundle).filter((e): e is [string, string] => typeof e[1] === "string"),
      );
    }
  }
  return {
    slug: v.slug,
    name: v.name,
    ...(typeof v.logoUrl === "string" ? { logoUrl: v.logoUrl } : {}),
    ...(typeof v.primaryColor === "string" ? { primaryColor: v.primaryColor } : {}),
    ...(typeof v.accentColor === "string" ? { accentColor: v.accentColor } : {}),
    ...(Object.keys(texts).length > 0 ? { texts } : {}),
  };
}

const TRACE = /^[0-9a-f]{32}$/;

export class GuardianApi {
  readonly #csrf = new Map<string, string>();

  constructor(private readonly fetchFn: typeof fetch = (...args) => fetch(...args)) {}

  async #request(path: string, init: RequestInit): Promise<{ status: number; body: unknown }> {
    let res: Response;
    try {
      res = await this.fetchFn(path, { credentials: "same-origin", ...init });
    } catch {
      throw new ApiError(0);
    }
    let body: unknown = null;
    if (res.status !== 204) {
      try {
        body = await res.json();
      } catch {
        body = null;
      }
    }
    if (!res.ok) {
      const trace = isRecord(body) && typeof body.traceId === "string" ? body.traceId : undefined;
      const reasons =
        isRecord(body) && strings(body.reasons)
          ? body.reasons.filter((r) => /^[a-z_]{1,40}$/.test(r))
          : [];
      throw new ApiError(
        res.status,
        trace !== undefined && TRACE.test(trace) ? trace : undefined,
        reasons,
      );
    }
    return { status: res.status, body };
  }

  async getInteraction(id: string): Promise<InteractionView> {
    const { body } = await this.#request(`/v1/interactions/${encodeURIComponent(id)}`, {
      headers: { Accept: "application/json" },
    });
    const view = parseView(body);
    if (view === undefined) throw new ApiError(502);
    this.#csrf.set(id, view.csrfToken);
    return view;
  }

  async #post(
    id: string,
    step: "login" | "consent" | "federate",
    payload: unknown,
  ): Promise<NextStep> {
    const path = `/v1/interactions/${encodeURIComponent(id)}/${step}`;
    const send = async (): Promise<unknown> => {
      const csrf = this.#csrf.get(id) ?? (await this.getInteraction(id)).csrfToken;
      const { body } = await this.#request(path, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Accept: "application/json",
          "X-CSRF-Token": csrf,
        },
        body: JSON.stringify(payload),
      });
      return body;
    };
    let body: unknown;
    try {
      body = await send();
    } catch (e) {
      if (!(e instanceof ApiError) || e.status !== 403) throw e;
      this.#csrf.delete(id); // token vencido o rotado: se renueva una sola vez
      body = await send();
    }
    const next = parseNext(body);
    if (next === undefined) throw new ApiError(502);
    return next;
  }

  login(id: string, email: string, password: string): Promise<NextStep> {
    return this.#post(id, "login", { email, password });
  }

  federate(id: string, sourceId: string): Promise<NextStep> {
    return this.#post(id, "federate", { sourceId });
  }

  consent(id: string, approve: boolean): Promise<NextStep> {
    return this.#post(id, "consent", { approve });
  }

  async getBranding(slug: string): Promise<Branding | undefined> {
    const { body } = await this.#request(`/v1/tenants/${encodeURIComponent(slug)}/branding`, {
      headers: { Accept: "application/json" },
    });
    return parseBranding(body);
  }

  /** Token CSRF de la sesión BFF actual, o `undefined` si no hay sesión. */
  async getSessionCsrf(): Promise<string | undefined> {
    try {
      const { body } = await this.#request("/v1/session/csrf", {
        headers: { Accept: "application/json" },
      });
      return isRecord(body) && typeof body.csrfToken === "string" ? body.csrfToken : undefined;
    } catch (e) {
      if (e instanceof ApiError && e.status === 401) return undefined;
      throw e;
    }
  }

  async logout(csrf: string): Promise<void> {
    await this.#request("/oauth2/logout", { method: "POST", headers: { "X-CSRF-Token": csrf } });
  }

  /** Formularios públicos del tenant (sin sesión ni CSRF: el navegador envía `Origin`). */
  async #form(tenant: string, path: string, payload: unknown): Promise<void> {
    await this.#request(`/v1/tenants/${encodeURIComponent(tenant)}/${path}`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Accept: "application/json" },
      body: JSON.stringify(payload),
    });
  }

  register(tenant: string, email: string, password: string, displayName?: string): Promise<void> {
    return this.#form(tenant, "register", {
      email,
      password,
      ...(displayName === undefined || displayName === "" ? {} : { displayName }),
    });
  }

  verifyEmail(tenant: string, token: string): Promise<void> {
    return this.#form(tenant, "verify-email", { token });
  }

  requestReset(tenant: string, email: string): Promise<void> {
    return this.#form(tenant, "password-reset/request", { email });
  }

  confirmReset(tenant: string, token: string, password: string): Promise<void> {
    return this.#form(tenant, "password-reset/confirm", { token, password });
  }
}
