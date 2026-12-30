// Cliente HTTP de login-ui hacia el auth-server (mismo origen, patrón BFF). Patrón: facade con
// CSRF automático — el token CSRF llega en la descripción de la interacción, se guarda SOLO en
// memoria y se adjunta solo a cada POST; si el servidor responde 403 se renueva una vez y se
// reintenta. Nunca se guardan tokens ni se lee `localStorage`: la UI no ve códigos de
// autorización, secretos ni access tokens (el final del flujo es una navegación del navegador).
import { parseSelfFields, type SelfField } from "./attributes";

/** Documento legal vigente (términos o privacidad): enlaces https y/o texto corto por idioma. */
export interface LegalDocument {
  readonly id: string;
  readonly type: "terms" | "privacy";
  readonly version: number;
  /** Bloqueante: hay que aceptarlo para continuar. */
  readonly required: boolean;
  readonly content: Readonly<
    Partial<Record<"es" | "en" | "pt", { readonly url?: string; readonly text?: string }>>
  >;
}

export interface InteractionView {
  readonly step: "login" | "mfa" | "enroll" | "terms" | "consent";
  /** La interacción reautentica una sesión existente con un segundo factor (RFC 9470). */
  readonly stepUp: boolean;
  readonly tenant: { readonly slug: string; readonly name: string };
  readonly client: { readonly name: string };
  readonly scopes: readonly string[];
  /** La interacción autoriza un dispositivo (RFC 8628): el consentimiento lo aclara. */
  readonly device: boolean;
  readonly csrfToken: string;
  /** Fuentes de federación habilitadas (botones "continuar con..."); `provider` = botón de marca. */
  readonly federation: readonly {
    readonly id: string;
    readonly name: string;
    readonly provider?: "google" | "apple";
  }[];
  /** El tenant permite entrar sin contraseña con una passkey. */
  readonly passkeyLogin: boolean;
  /** El tenant permite el autoregistro: sin esto no se ofrece "Crear una cuenta". */
  readonly registrationEnabled: boolean;
}

export type NextStep =
  | { readonly next: "mfa" }
  | { readonly next: "consent" }
  /** Aceptación de términos pendiente (documentos legales bloqueantes del tenant). */
  | { readonly next: "terms" }
  /** Aviso no bloqueante posterior al login (contraseña por vencer, nombre faltante). */
  | { readonly next: "notice" }
  | { readonly next: "resume"; readonly resumeUrl: string }
  | { readonly next: "redirect"; readonly redirectUrl: string };

/** Avisos de cuenta del usuario recién autenticado y el paso al que seguir con "Más tarde". */
export interface InteractionNotices {
  /** Vencimiento de la contraseña local (ISO 8601); ausente si no vence o no aplica. */
  readonly passwordExpiresAt?: string;
  readonly passwordDaysRemaining?: number;
  readonly passwordExpiryWarning: boolean;
  readonly missingName: boolean;
  readonly continue: NextStep;
}

export type FactorType = "totp" | "email" | "sms" | "webauthn";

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
  readonly enrollable: readonly FactorType[];
  readonly credentials: readonly { readonly id: string; readonly label: string | null }[];
}

/** Resultado de cerrar un factor: el siguiente paso y, al enrolar el primero, los códigos de recuperación. */
export type MfaDone = NextStep & { readonly recoveryCodes?: readonly string[] };

export interface TotpEnrollment {
  readonly factorId: string;
  readonly otpauthUri: string;
  readonly secret: string;
}

/** Branding público del tenant: identidad y el documento crudo, que se valida al aplicarlo. */
export interface Branding {
  readonly slug: string;
  readonly name: string;
  /** Documento completo (tokens globales y `screens.<screenId>`); `parseBrandingTokens` lo revalida. */
  readonly tokens: unknown;
}

/** Acciones del tenant que exigen captcha y la sitekey pública que debe usar cada una. */
export interface CaptchaPolicy {
  readonly actions: Readonly<Record<string, { readonly siteKey: string }>>;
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
  if (
    step !== "login" &&
    step !== "mfa" &&
    step !== "enroll" &&
    step !== "terms" &&
    step !== "consent"
  ) {
    return undefined;
  }
  if (typeof csrfToken !== "string" || !strings(scopes)) return undefined;
  if (typeof slug !== "string" || typeof name !== "string" || typeof v.client.name !== "string") {
    return undefined;
  }
  const federation: InteractionView["federation"] = Array.isArray(v.federation)
    ? (v.federation as unknown[]).flatMap((f) => {
        if (!isRecord(f) || typeof f.id !== "string" || typeof f.name !== "string") return [];
        const provider = f.provider === "google" || f.provider === "apple" ? f.provider : undefined;
        return [
          provider === undefined
            ? { id: f.id, name: f.name }
            : { id: f.id, name: f.name, provider },
        ];
      })
    : [];
  return {
    step,
    csrfToken,
    stepUp: v.stepUp === true,
    device: v.device === true,
    scopes,
    tenant: { slug, name },
    client: { name: v.client.name },
    federation,
    passkeyLogin: v.passkeyLogin === true,
    registrationEnabled: v.registrationEnabled === true,
  };
}

const FACTOR_TYPES: readonly string[] = ["totp", "email", "sms", "webauthn"];

function isFactorType(v: unknown): v is FactorType {
  return typeof v === "string" && FACTOR_TYPES.includes(v);
}

function parseMfaState(v: unknown): MfaState | undefined {
  if (!isRecord(v) || !Array.isArray(v.methods)) return undefined;
  const methods = (v.methods as unknown[]).flatMap((m): MfaMethod[] =>
    isRecord(m) && typeof m.id === "string" && isFactorType(m.type)
      ? [
          {
            id: m.id,
            type: m.type,
            label: typeof m.label === "string" ? m.label : null,
            destination: typeof m.destination === "string" ? m.destination : null,
          },
        ]
      : [],
  );
  const credentials = Array.isArray(v.credentials)
    ? (v.credentials as unknown[]).flatMap((c) =>
        isRecord(c) && typeof c.id === "string"
          ? [{ id: c.id, label: typeof c.label === "string" ? c.label : null }]
          : [],
      )
    : [];
  return {
    stepUp: v.stepUp === true,
    mustEnroll: v.mustEnroll === true,
    methods,
    recovery: v.recovery === true,
    enrollable: Array.isArray(v.enrollable) ? (v.enrollable as unknown[]).filter(isFactorType) : [],
    credentials,
  };
}

function parseNext(v: unknown): NextStep | undefined {
  if (!isRecord(v)) return undefined;
  if (v.next === "mfa") return { next: "mfa" };
  if (v.next === "consent") return { next: "consent" };
  if (v.next === "terms") return { next: "terms" };
  if (v.next === "notice") return { next: "notice" };
  if (v.next === "resume" && typeof v.resumeUrl === "string") {
    return { next: "resume", resumeUrl: v.resumeUrl };
  }
  if (v.next === "redirect" && typeof v.redirectUrl === "string") {
    return { next: "redirect", redirectUrl: v.redirectUrl };
  }
  return undefined;
}

const LEGAL_LANGS = ["es", "en", "pt"] as const;

/** Valida la lista de documentos legales del servidor (lo que no cumple la forma se descarta). */
export function parseLegalDocuments(v: unknown): readonly LegalDocument[] {
  if (!Array.isArray(v)) return [];
  return (v as unknown[]).flatMap((d): LegalDocument[] => {
    if (
      !isRecord(d) ||
      typeof d.id !== "string" ||
      (d.type !== "terms" && d.type !== "privacy") ||
      typeof d.version !== "number" ||
      !isRecord(d.content)
    ) {
      return [];
    }
    const content: Partial<Record<(typeof LEGAL_LANGS)[number], { url?: string; text?: string }>> =
      {};
    for (const lang of LEGAL_LANGS) {
      const entry = d.content[lang];
      if (!isRecord(entry)) continue;
      const item: { url?: string; text?: string } = {};
      if (typeof entry.url === "string") item.url = entry.url;
      if (typeof entry.text === "string") item.text = entry.text;
      if (item.url !== undefined || item.text !== undefined) content[lang] = item;
    }
    return [{ id: d.id, type: d.type, version: d.version, required: d.required === true, content }];
  });
}

function parseBranding(v: unknown): Branding | undefined {
  if (!isRecord(v) || typeof v.slug !== "string" || typeof v.name !== "string") return undefined;
  return { slug: v.slug, name: v.name, tokens: v };
}

function parseCaptchaPolicy(v: unknown): CaptchaPolicy {
  const actions: Record<string, { siteKey: string }> = {};
  if (isRecord(v) && isRecord(v.actions)) {
    for (const [action, entry] of Object.entries(v.actions)) {
      if (
        isRecord(entry) &&
        typeof entry.siteKey === "string" &&
        /^[a-z][a-z0-9_-]{0,31}$/.test(action)
      ) {
        actions[action] = { siteKey: entry.siteKey };
      }
    }
  }
  return { actions };
}

/** Cabecera con el token de captcha de un solo uso (GCT-1); el servidor lo consume en el acto. */
const CAPTCHA_HEADER = "X-Captcha-Token";

/** Campo señuelo: solo viaja si llegó con valor (una persona nunca lo completa). */
const trap = (website: string | undefined): { readonly website?: string } =>
  website === undefined ? {} : { website };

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
          ? body.reasons.filter((r) => /^[a-z][A-Za-z0-9_.]{0,80}$/.test(r))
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

  /** POST con CSRF automático (se renueva una sola vez ante 403); devuelve el cuerpo crudo. */
  async #postRaw(
    id: string,
    step: string,
    payload: unknown,
    extra: Readonly<Record<string, string>> = {},
  ): Promise<unknown> {
    const path = `/v1/interactions/${encodeURIComponent(id)}/${step}`;
    const send = async (): Promise<unknown> => {
      const csrf = this.#csrf.get(id) ?? (await this.getInteraction(id)).csrfToken;
      const { body } = await this.#request(path, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Accept: "application/json",
          "X-CSRF-Token": csrf,
          ...extra,
        },
        body: JSON.stringify(payload),
      });
      return body;
    };
    try {
      return await send();
    } catch (e) {
      if (!(e instanceof ApiError) || e.status !== 403) throw e;
      this.#csrf.delete(id); // token vencido o rotado: se renueva una sola vez
      return send();
    }
  }

  async #post(
    id: string,
    step: "login" | "consent" | "federate" | "terms" | "terms/decline",
    payload: unknown,
    extra: Readonly<Record<string, string>> = {},
  ): Promise<NextStep> {
    const next = parseNext(await this.#postRaw(id, step, payload, extra));
    if (next === undefined) throw new ApiError(502);
    return next;
  }

  async #postMfa(id: string, step: string, payload: unknown = {}): Promise<MfaDone> {
    const body = await this.#postRaw(id, `mfa/${step}`, payload);
    const next = parseNext(body);
    if (next === undefined) throw new ApiError(502);
    const codes = isRecord(body) && strings(body.recoveryCodes) ? body.recoveryCodes : undefined;
    return codes === undefined ? next : { ...next, recoveryCodes: codes };
  }

  async getMfa(id: string): Promise<MfaState> {
    const { body } = await this.#request(`/v1/interactions/${encodeURIComponent(id)}/mfa`, {
      headers: { Accept: "application/json" },
    });
    const state = parseMfaState(body);
    if (state === undefined) throw new ApiError(502);
    return state;
  }

  async sendOtp(id: string, factorId: string): Promise<void> {
    await this.#postRaw(id, "mfa/otp/send", { factorId });
  }

  verifyMfa(
    id: string,
    method: "totp" | "otp" | "recovery",
    code: string,
    factorId?: string,
  ): Promise<MfaDone> {
    return this.#postMfa(id, "verify", {
      method,
      code,
      ...(factorId === undefined ? {} : { factorId }),
    });
  }

  /** Opciones de la ceremonia de autenticación WebAuthn (JSON listo para `startAuthentication`). */
  webauthnOptions(id: string): Promise<unknown> {
    return this.#postRaw(id, "mfa/webauthn/options", {});
  }

  webauthnVerify(id: string, response: unknown): Promise<MfaDone> {
    return this.#postMfa(id, "webauthn/verify", { response });
  }

  async enrollTotp(id: string): Promise<TotpEnrollment> {
    const body = await this.#postRaw(id, "mfa/enroll/totp", {});
    if (
      !isRecord(body) ||
      typeof body.factorId !== "string" ||
      typeof body.otpauthUri !== "string" ||
      typeof body.secret !== "string"
    ) {
      throw new ApiError(502);
    }
    return { factorId: body.factorId, otpauthUri: body.otpauthUri, secret: body.secret };
  }

  confirmTotp(id: string, factorId: string, code: string): Promise<MfaDone> {
    return this.#postMfa(id, "enroll/totp/confirm", { factorId, code });
  }

  async enrollOtp(
    id: string,
    type: "email" | "sms",
    phone?: string,
  ): Promise<{ readonly factorId: string; readonly destination: string | null }> {
    const body = await this.#postRaw(id, "mfa/enroll/otp", {
      type,
      ...(phone === undefined ? {} : { phone }),
    });
    if (!isRecord(body) || typeof body.factorId !== "string") throw new ApiError(502);
    return {
      factorId: body.factorId,
      destination: typeof body.destination === "string" ? body.destination : null,
    };
  }

  confirmOtp(id: string, factorId: string, code: string): Promise<MfaDone> {
    return this.#postMfa(id, "enroll/otp/confirm", { factorId, code });
  }

  enrollWebauthnOptions(id: string): Promise<unknown> {
    return this.#postRaw(id, "mfa/enroll/webauthn/options", {});
  }

  enrollWebauthnVerify(id: string, response: unknown, label?: string): Promise<MfaDone> {
    return this.#postMfa(id, "enroll/webauthn/verify", {
      response,
      ...(label === undefined ? {} : { label }),
    });
  }

  login(
    id: string,
    email: string,
    password: string,
    captchaToken?: string,
    website?: string,
  ): Promise<NextStep> {
    return this.#post(
      id,
      "login",
      { email, password, ...trap(website) },
      captchaToken === undefined ? {} : { [CAPTCHA_HEADER]: captchaToken },
    );
  }

  /** Opciones de la ceremonia de passkey como primer factor (JSON para `startAuthentication`). */
  passkeyOptions(id: string): Promise<unknown> {
    return this.#postRaw(id, "passkey/options", {});
  }

  /** Cierra el login con la aserción de la passkey; el siguiente paso lo decide el servidor. */
  async passkeyVerify(id: string, response: unknown): Promise<NextStep> {
    const next = parseNext(await this.#postRaw(id, "passkey/verify", { response }));
    if (next === undefined) throw new ApiError(502);
    return next;
  }

  /** Avisos tras el login; 404 si la interacción no está autenticada (no se revela nada antes). */
  async getNotices(id: string): Promise<InteractionNotices> {
    const { body } = await this.#request(`/v1/interactions/${encodeURIComponent(id)}/notices`, {
      headers: { Accept: "application/json" },
    });
    const next = parseNext(isRecord(body) ? body.continue : undefined);
    if (!isRecord(body) || next === undefined || next.next === "notice") throw new ApiError(502);
    const days = body.passwordDaysRemaining;
    return {
      passwordExpiryWarning: body.passwordExpiryWarning === true,
      missingName: body.missingName === true,
      ...(typeof body.passwordExpiresAt === "string"
        ? { passwordExpiresAt: body.passwordExpiresAt }
        : {}),
      ...(typeof days === "number" && Number.isInteger(days) && days >= 0
        ? { passwordDaysRemaining: days }
        : {}),
      continue: next,
    };
  }

  federate(id: string, sourceId: string): Promise<NextStep> {
    return this.#post(id, "federate", { sourceId });
  }

  consent(id: string, approve: boolean): Promise<NextStep> {
    return this.#post(id, "consent", { approve });
  }

  /** Documentos pendientes de aceptar; 404 si la interacción no está autenticada (nada se revela antes). */
  async getTerms(id: string): Promise<readonly LegalDocument[]> {
    const { body } = await this.#request(`/v1/interactions/${encodeURIComponent(id)}/terms`, {
      headers: { Accept: "application/json" },
    });
    if (!isRecord(body)) throw new ApiError(502);
    return parseLegalDocuments(body.documents);
  }

  /** Acepta los documentos marcados (ids públicos); el servidor exige que cubran todo lo pendiente. */
  acceptTerms(id: string, accepted: readonly string[]): Promise<NextStep> {
    return this.#post(id, "terms", { accepted });
  }

  /** Rechaza los términos: el servidor cancela con `access_denied` y devuelve el redirect al cliente. */
  declineTerms(id: string): Promise<NextStep> {
    return this.#post(id, "terms/decline", {});
  }

  /** Documentos legales que muestra el alta; si no se pueden leer, el alta sigue (el servidor decide). */
  async getLegal(tenant: string): Promise<readonly LegalDocument[]> {
    try {
      const { body } = await this.#request(`/v1/tenants/${encodeURIComponent(tenant)}/legal`, {
        headers: { Accept: "application/json" },
      });
      return isRecord(body) ? parseLegalDocuments(body.documents) : [];
    } catch {
      return [];
    }
  }

  /**
   * Device grant (RFC 8628): la persona ingresó el `user_code`; devuelve el `interaction_id` de la
   * interacción de login y consentimiento. 404 = código inválido, vencido o ya usado; 429 = demasiados
   * intentos desde esta IP.
   */
  async verifyDeviceCode(userCode: string): Promise<string> {
    const { body } = await this.#request("/v1/device/verify", {
      method: "POST",
      headers: { "Content-Type": "application/json", Accept: "application/json" },
      body: JSON.stringify({ userCode }),
    });
    if (!isRecord(body) || typeof body.interactionId !== "string") throw new ApiError(502);
    return body.interactionId;
  }

  async getBranding(slug: string): Promise<Branding | undefined> {
    const { body } = await this.#request(`/v1/tenants/${encodeURIComponent(slug)}/branding`, {
      headers: { Accept: "application/json" },
    });
    return parseBranding(body);
  }

  /** Política de captcha del tenant. Si no se puede leer, se asume sin captcha: el servidor decide. */
  async getCaptchaPolicy(slug: string): Promise<CaptchaPolicy> {
    try {
      const { body } = await this.#request(`/v1/tenants/${encodeURIComponent(slug)}/captcha`, {
        headers: { Accept: "application/json" },
      });
      return parseCaptchaPolicy(body);
    } catch {
      return { actions: {} };
    }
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
  async #form(
    tenant: string,
    path: string,
    payload: unknown,
    captchaToken?: string,
  ): Promise<void> {
    await this.#request(`/v1/tenants/${encodeURIComponent(tenant)}/${path}`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json",
        ...(captchaToken === undefined ? {} : { [CAPTCHA_HEADER]: captchaToken }),
      },
      body: JSON.stringify(payload),
    });
  }

  /** Campos extensibles obligatorios que pide el alta; si no se pueden leer, el alta sigue (el servidor decide). */
  async getRegisterFields(tenant: string): Promise<readonly SelfField[]> {
    try {
      const { body } = await this.#request(
        `/v1/tenants/${encodeURIComponent(tenant)}/register-fields`,
        { headers: { Accept: "application/json" } },
      );
      return isRecord(body) ? parseSelfFields(body.fields) : [];
    } catch {
      return [];
    }
  }

  register(
    tenant: string,
    email: string,
    password: string,
    displayName?: string,
    captchaToken?: string,
    acceptedDocuments?: readonly string[],
    attributes?: Readonly<Record<string, unknown>>,
    website?: string,
  ): Promise<void> {
    return this.#form(
      tenant,
      "register",
      {
        email,
        password,
        ...(displayName === undefined || displayName === "" ? {} : { displayName }),
        ...(acceptedDocuments === undefined || acceptedDocuments.length === 0
          ? {}
          : { acceptedDocuments }),
        ...(attributes === undefined || Object.keys(attributes).length === 0 ? {} : { attributes }),
        ...trap(website),
      },
      captchaToken,
    );
  }

  verifyEmail(tenant: string, token: string): Promise<void> {
    return this.#form(tenant, "verify-email", { token });
  }

  requestReset(
    tenant: string,
    email: string,
    captchaToken?: string,
    website?: string,
  ): Promise<void> {
    return this.#form(tenant, "password-reset/request", { email, ...trap(website) }, captchaToken);
  }

  confirmReset(tenant: string, token: string, password: string, website?: string): Promise<void> {
    return this.#form(tenant, "password-reset/confirm", { token, password, ...trap(website) });
  }
}
