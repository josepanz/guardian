// Cliente de "Mi cuenta" (`/v1/me`) sobre la sesión BFF, para UIs propias. Patrón: facade tipada —
// recibe el `fetch` de `GuardianHttp` (cookies, CSRF y refresh ya resueltos). Un 401 con
// `insufficient_user_authentication` (RFC 9470) se reduce a `HeadlessError(401, …, ["step_up_required"])`.
import { HeadlessError, isRecord, type FactorType, type FetchFn } from "./client.js";

export interface AccountFactor {
  readonly id: string;
  readonly type: FactorType;
  readonly label: string | null;
  readonly destination: string | null;
  readonly usable: boolean;
}

export interface AccountSession {
  readonly id: string;
  readonly client: string | null;
  readonly createdAt: string;
  readonly lastSeenAt: string;
  readonly current: boolean;
}

export interface Account {
  readonly email: string;
  readonly displayName: string | null;
  readonly hasPassword: boolean;
  readonly tenant: { readonly slug: string; readonly name: string };
  readonly mfaMode: "off" | "optional" | "required";
  readonly factors: readonly AccountFactor[];
  readonly recoveryRemaining: number;
  readonly sessions: readonly AccountSession[];
}

const FACTORS: readonly string[] = ["totp", "email", "sms", "webauthn"];
const str = (v: unknown): string | null => (typeof v === "string" ? v : null);

function parseAccount(me: unknown, sessions: unknown): Account | undefined {
  if (!isRecord(me) || !isRecord(me.tenant) || !isRecord(me.mfa)) return undefined;
  const { email, hasPassword } = me;
  const { slug, name } = me.tenant;
  if (
    typeof email !== "string" ||
    typeof hasPassword !== "boolean" ||
    typeof slug !== "string" ||
    typeof name !== "string"
  )
    return undefined;
  const mode = me.mfa.mode;
  const factors = Array.isArray(me.mfa.factors)
    ? (me.mfa.factors as unknown[]).flatMap((f): AccountFactor[] =>
        isRecord(f) &&
        typeof f.id === "string" &&
        typeof f.type === "string" &&
        FACTORS.includes(f.type)
          ? [
              {
                id: f.id,
                type: f.type as FactorType,
                label: str(f.label),
                destination: str(f.destination),
                usable: f.usable === true,
              },
            ]
          : [],
      )
    : [];
  const list =
    isRecord(sessions) && Array.isArray(sessions.items) ? (sessions.items as unknown[]) : [];
  return {
    email,
    displayName: str(me.displayName),
    hasPassword,
    tenant: { slug, name },
    mfaMode: mode === "off" || mode === "required" ? mode : "optional",
    factors,
    recoveryRemaining: typeof me.mfa.recoveryRemaining === "number" ? me.mfa.recoveryRemaining : 0,
    sessions: list.flatMap((s): AccountSession[] =>
      isRecord(s) && typeof s.id === "string" && typeof s.createdAt === "string"
        ? [
            {
              id: s.id,
              client: str(s.client),
              createdAt: s.createdAt,
              lastSeenAt: typeof s.lastSeenAt === "string" ? s.lastSeenAt : s.createdAt,
              current: s.current === true,
            },
          ]
        : [],
    ),
  };
}

export class AccountClient {
  readonly #fetch: FetchFn;
  readonly #base: string;

  constructor(o: { readonly fetch: FetchFn; readonly baseUrl?: string }) {
    this.#fetch = o.fetch;
    this.#base = o.baseUrl ?? "";
  }

  async #call(path: string, init: RequestInit = {}): Promise<unknown> {
    let res: Response;
    try {
      res = await this.#fetch(`${this.#base}${path}`, init);
    } catch {
      throw new HeadlessError(0);
    }
    if (
      res.status === 401 &&
      res.headers.get("www-authenticate")?.includes("insufficient_user_authentication") === true
    )
      throw new HeadlessError(401, undefined, ["step_up_required"]);
    const body: unknown = res.status === 204 ? null : await res.json().catch(() => null);
    if (!res.ok) throw new HeadlessError(res.status);
    return body;
  }

  #post(path: string, body?: unknown): Promise<unknown> {
    return this.#call(path, {
      method: "POST",
      ...(body === undefined
        ? {}
        : { headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) }),
    });
  }

  async me(): Promise<Account> {
    const [me, sessions] = await Promise.all([this.#call("/v1/me"), this.#call("/v1/me/sessions")]);
    const account = parseAccount(me, sessions);
    if (account === undefined) throw new HeadlessError(502);
    return account;
  }

  async removeFactor(id: string): Promise<void> {
    await this.#call(`/v1/me/factors/${encodeURIComponent(id)}`, { method: "DELETE" });
  }

  async regenerateRecovery(): Promise<readonly string[]> {
    const b = await this.#post("/v1/me/recovery-codes");
    const codes = isRecord(b) ? b.recoveryCodes : undefined;
    if (!Array.isArray(codes) || !codes.every((c) => typeof c === "string"))
      throw new HeadlessError(502);
    return codes;
  }

  async changePassword(currentPassword: string, newPassword: string): Promise<void> {
    await this.#post("/v1/me/password", { currentPassword, newPassword });
  }

  async revokeSession(id: string): Promise<void> {
    await this.#call(`/v1/me/sessions/${encodeURIComponent(id)}`, { method: "DELETE" });
  }

  async revokeOthers(): Promise<number> {
    const b = await this.#post("/v1/me/sessions/revoke-others");
    return isRecord(b) && typeof b.revoked === "number" ? b.revoked : 0;
  }
}
