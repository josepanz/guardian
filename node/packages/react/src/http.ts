// Cliente HTTP del BFF: cookies HttpOnly (`credentials: include`), CSRF automático y refresh
// transparente ante 401. Patrón: decorator de `fetch`. El token CSRF vive SOLO en memoria (se pide
// a `csrfPath` y se reemplaza si el servidor lo rechaza); no hay tokens de acceso en JS.
import { RefreshCoordinator, type RefreshCoordinatorOptions } from "./refresh.js";

export type FetchFn = (input: string, init?: RequestInit) => Promise<Response>;

export interface GuardianHttpOptions {
  /** Origen del BFF (default: mismo origen). */
  readonly baseUrl?: string;
  readonly csrfPath?: string;
  /**
   * Ruta de renovación. Por defecto `/v1/session/refresh` (BFF genérico, POST sin cuerpo); con
   * `refreshClientId` es el endpoint de token del auth-server (`/oauth2/token`).
   */
  readonly refreshPath?: string;
  /**
   * `client_id` del cliente BFF (público, con `cookieSession`): renueva contra el endpoint de token
   * del auth-server con el refresh token de la cookie (que JS nunca ve) y CSRF firmado.
   */
  readonly refreshClientId?: string;
  readonly fetch?: FetchFn;
  readonly locks?: RefreshCoordinatorOptions["locks"];
  readonly storage?: RefreshCoordinatorOptions["storage"];
  /** Se invoca si el refresh falla: la sesión terminó. */
  readonly onSessionLost?: () => void;
}

const SAFE = new Set(["GET", "HEAD", "OPTIONS"]);

export class GuardianHttp {
  readonly #fetch: FetchFn;
  readonly #coordinator: RefreshCoordinator;
  #csrf: string | undefined;
  #csrfInflight: Promise<string> | undefined;

  constructor(private readonly o: GuardianHttpOptions = {}) {
    this.#fetch = o.fetch ?? ((i, init) => fetch(i, init));
    this.#coordinator = new RefreshCoordinator({
      refresh: () => this.#doRefresh(),
      ...(o.locks === undefined ? {} : { locks: o.locks }),
      storage: o.storage === undefined ? defaultStorage() : o.storage,
    });
  }

  get coordinator(): RefreshCoordinator {
    return this.#coordinator;
  }

  #url(path: string): string {
    return `${this.o.baseUrl ?? ""}${path}`;
  }

  async #doRefresh(): Promise<boolean> {
    const clientId = this.o.refreshClientId;
    let res: Response;
    if (clientId === undefined) {
      res = await this.send(this.o.refreshPath ?? "/v1/session/refresh", { method: "POST" }, false);
    } else {
      // Refresh por cookie contra el token endpoint: exige CSRF (de la sesión vigente) y Origin.
      res = await this.send(this.o.refreshPath ?? "/oauth2/token", {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({ grant_type: "refresh_token", client_id: clientId }).toString(),
      });
    }
    this.#csrf = undefined; // el token CSRF va ligado a la sesión: se vuelve a pedir
    return res.ok;
  }

  /** Token CSRF de la sesión actual (single-flight; solo en memoria). */
  csrfToken(): Promise<string> {
    if (this.#csrf !== undefined) return Promise.resolve(this.#csrf);
    this.#csrfInflight ??= (async () => {
      const res = await this.#fetch(this.#url(this.o.csrfPath ?? "/v1/session/csrf"), {
        credentials: "include",
        headers: { accept: "application/json" },
      });
      const body: unknown = res.ok ? await res.json().catch(() => undefined) : undefined;
      const token =
        typeof body === "object" && body !== null && "csrfToken" in body
          ? body.csrfToken
          : undefined;
      if (typeof token !== "string" || token === "") throw new Error("CSRF_UNAVAILABLE");
      this.#csrf = token;
      return token;
    })().finally(() => {
      this.#csrfInflight = undefined;
    });
    return this.#csrfInflight;
  }

  /** Una request con cookies y CSRF (si el método no es seguro), sin refresh. */
  async send(path: string, init: RequestInit = {}, withCsrf = true): Promise<Response> {
    const method = (init.method ?? "GET").toUpperCase();
    const headers = new Headers(init.headers);
    if (withCsrf && !SAFE.has(method)) headers.set("x-csrf-token", await this.csrfToken());
    return this.#fetch(this.#url(path), { ...init, method, headers, credentials: "include" });
  }

  /** `fetch` del BFF: ante 401 renueva (single-flight, entre pestañas) y reintenta UNA vez. */
  async fetch(path: string, init: RequestInit = {}): Promise<Response> {
    const first = await this.send(path, init);
    if (first.status === 403 && !SAFE.has((init.method ?? "GET").toUpperCase())) {
      this.#csrf = undefined; // CSRF vencido o rotado: se pide uno nuevo y se reintenta
      const retry = await this.send(path, init);
      if (retry.status !== 401) return retry;
      return this.#afterUnauthorized(path, init);
    }
    if (first.status !== 401) return first;
    return this.#afterUnauthorized(path, init);
  }

  async #afterUnauthorized(path: string, init: RequestInit): Promise<Response> {
    const renewed = await this.#coordinator.refresh().catch(() => false);
    if (!renewed) {
      this.o.onSessionLost?.();
      return new Response(null, { status: 401 });
    }
    return this.send(path, init);
  }
}

function defaultStorage(): Pick<Storage, "getItem" | "setItem"> | null {
  try {
    return typeof localStorage === "undefined" ? null : localStorage;
  } catch {
    return null; // acceso denegado (modo privado estricto)
  }
}
