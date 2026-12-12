// Modelos de la API de administración y sus parsers. Cada modelo refleja la vista que devuelve el
// auth-server (ids públicos, nunca internos; sin secretos ni material de clave).
import {
  bool,
  num,
  obj,
  record,
  str,
  strOrNull,
  strings,
  withDefault,
  type Json,
  type Parser,
} from "./parse";

export interface Tenant {
  readonly id: string;
  readonly slug: string;
  readonly name: string;
  readonly status: string;
  readonly createdAt: string;
  readonly passkeyLogin: boolean;
  readonly mfa: Json | null;
}
export const tenant: Parser<Tenant> = obj<Tenant>({
  id: str,
  slug: str,
  name: str,
  status: str,
  createdAt: str,
  passkeyLogin: withDefault(bool, false),
  mfa: (v) => record(v) ?? null,
});

export interface User {
  readonly id: string;
  readonly email: string;
  readonly displayName: string | null;
  readonly status: string;
  readonly emailVerified: boolean;
  readonly lastLoginAt: string | null;
}
export const user: Parser<User> = obj<User>({
  id: str,
  email: str,
  displayName: strOrNull,
  status: str,
  emailVerified: bool,
  lastLoginAt: strOrNull,
});

export interface Role {
  readonly id: string;
  readonly name: string;
  readonly description: string | null;
  readonly system: boolean;
  readonly privileged: boolean;
  readonly permissions: readonly string[];
}
export const role: Parser<Role> = obj<Role>({
  id: str,
  name: str,
  description: strOrNull,
  system: bool,
  privileged: bool,
  permissions: strings,
});

export interface Permission {
  readonly id: string;
  readonly key: string;
}
export const permission: Parser<Permission> = obj<Permission>({ id: str, key: str });

export interface Consumer {
  readonly id: string;
  readonly name: string;
  readonly description: string | null;
  readonly status: string;
}
export const consumer: Parser<Consumer> = obj<Consumer>({
  id: str,
  name: str,
  description: strOrNull,
  status: str,
});

export interface M2mSource {
  readonly id: string;
  readonly name: string;
  readonly audience: string;
  readonly status: string;
}
export const m2mSource: Parser<M2mSource> = obj<M2mSource>({
  id: str,
  name: str,
  audience: str,
  status: str,
});

export interface ClientProfile {
  readonly id: string;
  readonly name: string;
}
export const clientProfile: Parser<ClientProfile> = obj<ClientProfile>({ id: str, name: str });

export interface ApiClient {
  readonly id: string;
  readonly clientId: string;
  readonly name: string;
  readonly consumerId: string;
  readonly profile: string | null;
  readonly allowedAuthModes: readonly string[];
  readonly scopes: readonly string[];
  readonly allowedIps: readonly string[];
  readonly rateLimitPerMinute: number;
  readonly burst: number;
  readonly expiresAt: string | null;
  readonly status: string;
  readonly statusReason: string | null;
  readonly lastUsedAt: string | null;
}
export const apiClient: Parser<ApiClient> = obj<ApiClient>({
  id: str,
  clientId: str,
  name: str,
  consumerId: str,
  profile: strOrNull,
  allowedAuthModes: strings,
  scopes: strings,
  allowedIps: strings,
  rateLimitPerMinute: num,
  burst: num,
  expiresAt: strOrNull,
  status: str,
  statusReason: strOrNull,
  lastUsedAt: strOrNull,
});

export interface Credential {
  readonly id: string;
  readonly type: "api_key" | "public_key" | "secret";
  readonly generation: number;
  readonly hint: string | null;
  readonly status: string;
  readonly graceUntil: string | null;
  readonly expiresAt: string | null;
}
export const credential: Parser<Credential> = obj<Credential>({
  id: str,
  type: (v) => (v === "api_key" || v === "public_key" || v === "secret" ? v : undefined),
  generation: num,
  hint: strOrNull,
  status: str,
  graceUntil: strOrNull,
  expiresAt: strOrNull,
});

/** Secretos recién emitidos: viajan UNA vez; la UI los muestra y no los conserva. */
export interface IssuedSecrets {
  readonly secret: string | undefined;
  readonly apiKey: string | undefined;
}

export function issuedSecrets(body: unknown): IssuedSecrets {
  const root = record(body);
  const creds = record(root?.credentials) ?? root;
  const secret = record(creds?.secret);
  const apiKey = record(creds?.apiKey);
  return { secret: str(secret?.secret), apiKey: str(apiKey?.key) };
}

export interface CaptchaSite {
  readonly id: string;
  readonly name: string;
  readonly siteKey: string;
  readonly allowedHosts: readonly string[];
  readonly status: string;
  readonly hasGatewaySecret: boolean;
  readonly secretGraceUntil: string | null;
}
export const captchaSite: Parser<CaptchaSite> = obj<CaptchaSite>({
  id: str,
  name: str,
  siteKey: str,
  allowedHosts: strings,
  status: str,
  hasGatewaySecret: bool,
  secretGraceUntil: strOrNull,
});

export interface MasterKey {
  readonly version: number;
  readonly state: string;
  readonly kcv: string;
  readonly provider: string;
  readonly activatedAt: string | null;
  readonly retiredAt: string | null;
}
export const masterKey: Parser<MasterKey> = obj<MasterKey>({
  version: num,
  state: str,
  kcv: str,
  provider: str,
  activatedAt: strOrNull,
  retiredAt: strOrNull,
});

export interface ProviderChannel {
  readonly channel: string;
  readonly providers: readonly { readonly name: string; readonly state: string }[];
}
export const providerChannel: Parser<ProviderChannel> = (v) => {
  const channel = str(record(v)?.channel);
  const raw = record(v)?.providers;
  if (channel === undefined || !Array.isArray(raw)) return undefined;
  const providers = (raw as unknown[]).flatMap((p) => {
    const parsed = obj<{ name: string; state: string }>({ name: str, state: str })(p);
    return parsed === undefined ? [] : [parsed];
  });
  return { channel, providers };
};

export interface LedgerEntry {
  readonly id: string;
  readonly at: string;
  readonly channel: string;
  readonly provider: string;
  readonly recipient: string;
  readonly template: string;
  readonly status: string;
  readonly attempt: number;
}
export const ledgerEntry: Parser<LedgerEntry> = obj<LedgerEntry>({
  id: str,
  at: str,
  channel: str,
  provider: str,
  recipient: str,
  template: str,
  status: str,
  attempt: num,
});

export interface AuditEvent {
  readonly seq: number;
  readonly at: string;
  readonly actor: string;
  readonly action: string;
  readonly resource: string;
  readonly outcome: string;
  readonly reason: string;
  readonly hash: string;
}
export const auditEvent: Parser<AuditEvent> = obj<AuditEvent>({
  seq: num,
  at: str,
  actor: str,
  action: str,
  resource: str,
  outcome: str,
  reason: str,
  hash: str,
});

export type AuditVerification =
  | { readonly ok: true; readonly length: number; readonly head: string }
  | { readonly ok: false; readonly code: string };

export const auditVerification: Parser<AuditVerification> = (v) => {
  const r = record(v);
  if (r?.ok === true && typeof r.length === "number" && typeof r.head === "string") {
    return { ok: true, length: r.length, head: r.head };
  }
  if (r?.ok === false && typeof r.code === "string") return { ok: false, code: r.code };
  return undefined;
};

export interface MakerRequest {
  readonly id: string;
  readonly action: string;
  readonly status: string;
  readonly requestedBy: string;
  readonly decidedBy: string | null;
  readonly expiresAt: string;
}
export const makerRequest: Parser<MakerRequest> = obj<MakerRequest>({
  id: str,
  action: str,
  status: str,
  requestedBy: str,
  decidedBy: strOrNull,
  expiresAt: str,
});

export interface IdentitySource {
  readonly id: string;
  readonly kind: string;
  readonly name: string;
  readonly enabled: boolean;
  readonly priority: number;
  readonly hasSecret: boolean;
  readonly federatedMfaPolicy: "trust_idp_amr" | "require_local_mfa";
}
export const identitySource: Parser<IdentitySource> = obj<IdentitySource>({
  id: str,
  kind: str,
  name: str,
  enabled: bool,
  priority: num,
  hasSecret: bool,
  federatedMfaPolicy: (v) =>
    v === "trust_idp_amr" || v === "require_local_mfa" ? v : "require_local_mfa",
});

export interface Me {
  readonly subject: string;
  readonly email: string;
  readonly displayName: string | null;
  readonly tenant: { readonly id: string; readonly slug: string; readonly name: string };
  readonly permissions: readonly string[];
  readonly acr: string | null;
}
export const me: Parser<Me> = (v) => {
  const r = record(v);
  const t = record(r?.tenant);
  const session = record(r?.session);
  const base = obj<{ subject: string; email: string; permissions: readonly string[] }>({
    subject: str,
    email: str,
    permissions: strings,
  })(v);
  const tenantId = str(t?.id);
  const slug = str(t?.slug);
  const name = str(t?.name);
  if (base === undefined || tenantId === undefined || slug === undefined || name === undefined) {
    return undefined;
  }
  return {
    ...base,
    displayName: strOrNull(r?.displayName) ?? null,
    tenant: { id: tenantId, slug, name },
    acr: strOrNull(session?.acr) ?? null,
  };
};
