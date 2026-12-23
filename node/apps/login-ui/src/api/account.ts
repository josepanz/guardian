// Cliente HTTP de "Mi cuenta" (`/v1/me`) sobre la sesión BFF. Patrón: facade tipada — recibe un
// `fetch` de `GuardianHttp` (`@josepanz/guardian-react`: cookies HttpOnly, CSRF automático y
// renovación transparente) y valida con type guards todo lo que vuelve; el cuerpo de un error
// nunca se muestra. Un 401 con `insufficient_user_authentication` (RFC 9470) se traduce a
// `StepUpRequiredError`, con el `acr` y el `max_age` que hay que pedir al reautenticar.
import { parseSelfFields, parseValues, type SelfField } from "./attributes";
import { parseLegalDocuments, type FactorType, type LegalDocument } from "./client";

export interface StepUpChallenge {
  readonly acr?: string;
  readonly maxAge?: number;
}

/** El servidor exige una autenticación más fuerte o más reciente para esta operación. */
export class StepUpRequiredError extends Error {
  constructor(readonly challenge: StepUpChallenge) {
    super("STEP_UP_REQUIRED");
    this.name = "StepUpRequiredError";
  }
}

/** Error HTTP genérico: solo el estado (el cuerpo del servidor no se propaga a la pantalla). */
export class AccountError extends Error {
  constructor(
    readonly status: number,
    /** Razones de política de contraseña (conjunto cerrado del servidor), si las hay. */
    readonly reasons: readonly string[] = [],
  ) {
    super(`HTTP ${String(status)}`);
    this.name = "AccountError";
  }
}

export interface AccountFactor {
  readonly id: string;
  readonly type: FactorType;
  readonly label: string | null;
  readonly destination: string | null;
  readonly createdAt: string;
  readonly usable: boolean;
}

export interface Me {
  readonly email: string;
  readonly displayName: string | null;
  readonly hasPassword: boolean;
  /** Vencimiento de la contraseña local (ISO 8601); ausente si no vence o no aplica. */
  readonly passwordExpiresAt?: string;
  readonly passwordDaysRemaining?: number;
  /** El servidor indica que corresponde avisar del vencimiento (umbral alcanzado). */
  readonly passwordExpiryWarning: boolean;
  /** El usuario no tiene nombre para mostrar. */
  readonly missingName: boolean;
  /** Atributos extensibles que la persona puede editar (`editableBy: self`) y sus valores. */
  readonly attributes: {
    readonly fields: readonly SelfField[];
    readonly values: Readonly<Record<string, unknown>>;
  };
  readonly tenant: { readonly slug: string; readonly name: string };
  readonly mfa: {
    readonly mode: "off" | "optional" | "required";
    readonly allowedFactors: readonly FactorType[];
    readonly factors: readonly AccountFactor[];
    readonly recoveryRemaining: number;
    readonly passkeyLogin: boolean;
  };
}

/** Versión aceptada de un documento legal y si sigue siendo la vigente. */
export interface AcceptedLegal {
  readonly documentId: string;
  readonly type: "terms" | "privacy";
  readonly version: number;
  readonly acceptedAt: string;
  readonly current: boolean;
}

export interface MyLegal {
  readonly accepted: readonly AcceptedLegal[];
  readonly pending: readonly LegalDocument[];
}

export interface AccountSession {
  readonly id: string;
  readonly client: string | null;
  readonly createdAt: string;
  readonly lastSeenAt: string;
  readonly current: boolean;
}

export interface TotpSetup {
  readonly factorId: string;
  readonly otpauthUri: string;
  readonly secret: string;
}

export type FetchLike = (path: string, init?: RequestInit) => Promise<Response>;

type Json = Readonly<Record<string, unknown>>;
const isRecord = (v: unknown): v is Json =>
  typeof v === "object" && v !== null && !Array.isArray(v);
const FACTOR_TYPES: readonly string[] = ["totp", "email", "sms", "webauthn"];
const isFactorType = (v: unknown): v is FactorType =>
  typeof v === "string" && FACTOR_TYPES.includes(v);
const str = (v: unknown): string | null => (typeof v === "string" ? v : null);

function parseFactor(v: unknown): AccountFactor[] {
  if (!isRecord(v) || typeof v.id !== "string" || !isFactorType(v.type)) return [];
  return [
    {
      id: v.id,
      type: v.type,
      label: str(v.label),
      destination: str(v.destination),
      createdAt: str(v.createdAt) ?? "",
      usable: v.usable === true,
    },
  ];
}

function parseMe(v: unknown): Me | undefined {
  if (!isRecord(v) || !isRecord(v.tenant) || !isRecord(v.mfa)) return undefined;
  const { mfa } = v;
  if (typeof v.email !== "string" || typeof v.tenant.slug !== "string") return undefined;
  const mode = mfa.mode;
  if (mode !== "off" && mode !== "optional" && mode !== "required") return undefined;
  return {
    email: v.email,
    displayName: str(v.displayName),
    hasPassword: v.hasPassword === true,
    passwordExpiryWarning: v.passwordExpiryWarning === true,
    missingName: v.missingName === true,
    attributes: isRecord(v.attributes)
      ? { fields: parseSelfFields(v.attributes.fields), values: parseValues(v.attributes.values) }
      : { fields: [], values: {} },
    ...(typeof v.passwordExpiresAt === "string" ? { passwordExpiresAt: v.passwordExpiresAt } : {}),
    ...(typeof v.passwordDaysRemaining === "number" &&
    Number.isInteger(v.passwordDaysRemaining) &&
    v.passwordDaysRemaining >= 0
      ? { passwordDaysRemaining: v.passwordDaysRemaining }
      : {}),
    tenant: { slug: v.tenant.slug, name: str(v.tenant.name) ?? v.tenant.slug },
    mfa: {
      mode,
      allowedFactors: Array.isArray(mfa.allowedFactors)
        ? (mfa.allowedFactors as unknown[]).filter(isFactorType)
        : [],
      factors: Array.isArray(mfa.factors) ? (mfa.factors as unknown[]).flatMap(parseFactor) : [],
      recoveryRemaining: typeof mfa.recoveryRemaining === "number" ? mfa.recoveryRemaining : 0,
      passkeyLogin: mfa.passkeyLogin === true,
    },
  };
}

/** Lee `acr_values` y `max_age` del desafío `WWW-Authenticate` de RFC 9470. */
export function parseStepUp(header: string | null): StepUpChallenge | undefined {
  if (!header?.includes("insufficient_user_authentication")) return undefined;
  const acr = /acr_values="([^"]{1,256})"/.exec(header)?.[1];
  const maxAge = /max_age="(\d{1,6})"/.exec(header)?.[1];
  return {
    ...(acr === undefined ? {} : { acr }),
    ...(maxAge === undefined ? {} : { maxAge: Number(maxAge) }),
  };
}

async function reasonsOf(res: Response): Promise<readonly string[]> {
  try {
    const body: unknown = await res.json();
    return isRecord(body) && Array.isArray(body.reasons)
      ? (body.reasons as unknown[]).filter(
          (r): r is string => typeof r === "string" && /^[a-z][A-Za-z0-9_.]{0,80}$/.test(r),
        )
      : [];
  } catch {
    return [];
  }
}

export class AccountApi {
  constructor(private readonly doFetch: FetchLike) {}

  async #call(path: string, init: RequestInit = {}): Promise<unknown> {
    const method = init.method ?? "GET";
    const withBody = init.body !== undefined;
    let res: Response;
    try {
      res = await this.doFetch(path, {
        ...init,
        method,
        headers: {
          Accept: "application/json",
          ...(withBody ? { "Content-Type": "application/json" } : {}),
        },
      });
    } catch {
      throw new AccountError(0);
    }
    if (res.status === 401) {
      const challenge = parseStepUp(res.headers.get("www-authenticate"));
      if (challenge !== undefined) throw new StepUpRequiredError(challenge);
    }
    if (!res.ok) throw new AccountError(res.status, await reasonsOf(res));
    if (res.status === 204) return null;
    try {
      return await res.json();
    } catch {
      return null;
    }
  }

  #post(path: string, body?: unknown): Promise<unknown> {
    return this.#call(path, {
      method: "POST",
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    });
  }

  async me(): Promise<Me> {
    const me = parseMe(await this.#call("/v1/me"));
    if (me === undefined) throw new AccountError(502);
    return me;
  }

  /** Versiones de términos que la persona aceptó y cuándo, y lo que le falta aceptar. */
  async legal(): Promise<MyLegal> {
    const b = await this.#call("/v1/me/legal");
    if (!isRecord(b) || !Array.isArray(b.accepted)) throw new AccountError(502);
    const accepted = (b.accepted as unknown[]).flatMap((a): AcceptedLegal[] =>
      isRecord(a) &&
      typeof a.documentId === "string" &&
      (a.type === "terms" || a.type === "privacy") &&
      typeof a.version === "number" &&
      typeof a.acceptedAt === "string"
        ? [
            {
              documentId: a.documentId,
              type: a.type,
              version: a.version,
              acceptedAt: a.acceptedAt,
              current: a.current === true,
            },
          ]
        : [],
    );
    return { accepted, pending: parseLegalDocuments(b.pending) };
  }

  /** Edita los atributos `editableBy: self` (parche; `null` borra un campo). 422 = razones por campo. */
  async updateAttributes(
    patch: Readonly<Record<string, unknown>>,
  ): Promise<{ fields: readonly SelfField[]; values: Readonly<Record<string, unknown>> }> {
    const b = await this.#call("/v1/me/attributes", {
      method: "PATCH",
      body: JSON.stringify({ attributes: patch }),
    });
    if (!isRecord(b)) throw new AccountError(502);
    return { fields: parseSelfFields(b.fields), values: parseValues(b.values) };
  }

  /** Edita el nombre para mostrar (el email no se edita). 400 = nombre inválido. */
  async updateName(displayName: string): Promise<string> {
    const b = await this.#call("/v1/me", {
      method: "PATCH",
      body: JSON.stringify({ displayName }),
    });
    if (!isRecord(b) || typeof b.displayName !== "string") throw new AccountError(502);
    return b.displayName;
  }

  async beginTotp(): Promise<TotpSetup> {
    const b = await this.#post("/v1/me/factors/totp");
    if (
      !isRecord(b) ||
      typeof b.factorId !== "string" ||
      typeof b.otpauthUri !== "string" ||
      typeof b.secret !== "string"
    ) {
      throw new AccountError(502);
    }
    return { factorId: b.factorId, otpauthUri: b.otpauthUri, secret: b.secret };
  }

  async beginOtp(
    type: "email" | "sms",
    phone?: string,
  ): Promise<{ readonly factorId: string; readonly destination: string | null }> {
    const b = await this.#post("/v1/me/factors/otp", {
      type,
      ...(phone === undefined ? {} : { phone }),
    });
    if (!isRecord(b) || typeof b.factorId !== "string") throw new AccountError(502);
    return { factorId: b.factorId, destination: str(b.destination) };
  }

  /** Confirma TOTP u OTP; devuelve los códigos de recuperación solo si es el primer factor. */
  async confirm(kind: "totp" | "otp", factorId: string, code: string): Promise<readonly string[]> {
    return this.#codesOf(await this.#post(`/v1/me/factors/${kind}/confirm`, { factorId, code }));
  }

  webauthnOptions(): Promise<unknown> {
    return this.#post("/v1/me/factors/webauthn/options");
  }

  async webauthnVerify(response: unknown, label?: string): Promise<readonly string[]> {
    return this.#codesOf(
      await this.#post("/v1/me/factors/webauthn/verify", {
        response,
        ...(label === undefined ? {} : { label }),
      }),
    );
  }

  #codesOf(body: unknown): readonly string[] {
    return isRecord(body) && Array.isArray(body.recoveryCodes)
      ? (body.recoveryCodes as unknown[]).filter((c): c is string => typeof c === "string")
      : [];
  }

  async removeFactor(id: string): Promise<void> {
    await this.#call(`/v1/me/factors/${encodeURIComponent(id)}`, { method: "DELETE" });
  }

  async regenerateRecovery(): Promise<readonly string[]> {
    const codes = this.#codesOf(await this.#post("/v1/me/recovery-codes"));
    if (codes.length === 0) throw new AccountError(502);
    return codes;
  }

  async sessions(): Promise<readonly AccountSession[]> {
    const b = await this.#call("/v1/me/sessions");
    if (!isRecord(b) || !Array.isArray(b.items)) throw new AccountError(502);
    return (b.items as unknown[]).flatMap((s): AccountSession[] =>
      isRecord(s) && typeof s.id === "string"
        ? [
            {
              id: s.id,
              client: str(s.client),
              createdAt: str(s.createdAt) ?? "",
              lastSeenAt: str(s.lastSeenAt) ?? "",
              current: s.current === true,
            },
          ]
        : [],
    );
  }

  async revokeSession(id: string): Promise<void> {
    await this.#call(`/v1/me/sessions/${encodeURIComponent(id)}`, { method: "DELETE" });
  }

  async revokeOthers(): Promise<number> {
    const b = await this.#post("/v1/me/sessions/revoke-others");
    return isRecord(b) && typeof b.revoked === "number" ? b.revoked : 0;
  }

  async changePassword(currentPassword: string, newPassword: string): Promise<void> {
    await this.#post("/v1/me/password", { currentPassword, newPassword });
  }

  async logout(): Promise<void> {
    await this.#call("/oauth2/logout", { method: "POST" });
  }
}
