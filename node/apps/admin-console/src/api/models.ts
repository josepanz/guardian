// Modelos de la API de administración y sus parsers. Cada modelo refleja la vista que devuelve el
// auth-server (ids públicos, nunca internos; sin secretos ni material de clave).
import {
  arrayOf,
  bool,
  num,
  numOrNull,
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
  readonly registrationEnabled: boolean;
  readonly tokenProfile: string;
  readonly mfa: Json | null;
  readonly deletedAt: string | null;
  /** Atributos extensibles declarados por el tenant (oleada 22). */
  readonly attributes: Json;
}
export const tenant: Parser<Tenant> = obj<Tenant>({
  id: str,
  slug: str,
  name: str,
  status: str,
  createdAt: str,
  passkeyLogin: withDefault(bool, false),
  registrationEnabled: withDefault(bool, false),
  tokenProfile: withDefault(str, "classic"),
  mfa: (v) => record(v) ?? null,
  deletedAt: withDefault(strOrNull, null),
  attributes: withDefault(record, {}),
});

export interface User {
  readonly id: string;
  readonly email: string;
  readonly displayName: string | null;
  readonly status: string;
  readonly emailVerified: boolean;
  readonly lastLoginAt: string | null;
  readonly deletedAt: string | null;
  /** Atributos extensibles declarados por el tenant (oleada 22). */
  readonly attributes: Json;
}
export const user: Parser<User> = obj<User>({
  id: str,
  email: str,
  displayName: strOrNull,
  status: str,
  emailVerified: bool,
  lastLoginAt: strOrNull,
  deletedAt: withDefault(strOrNull, null),
  attributes: withDefault(record, {}),
});

export interface Role {
  readonly id: string;
  readonly name: string;
  readonly description: string | null;
  readonly system: boolean;
  readonly privileged: boolean;
  readonly permissions: readonly string[];
  readonly status: string;
  readonly deletedAt: string | null;
  /** Atributos extensibles declarados por el tenant (oleada 22). */
  readonly attributes: Json;
}
export const role: Parser<Role> = obj<Role>({
  id: str,
  name: str,
  description: strOrNull,
  system: bool,
  privileged: bool,
  permissions: strings,
  status: withDefault(str, "active"),
  deletedAt: withDefault(strOrNull, null),
  attributes: withDefault(record, {}),
});

export interface Permission {
  readonly id: string;
  readonly key: string;
  readonly description: string | null;
}
export const permission: Parser<Permission> = obj<Permission>({
  id: str,
  key: str,
  description: withDefault(strOrNull, null),
});

export interface Consumer {
  readonly id: string;
  readonly name: string;
  readonly description: string | null;
  readonly status: string;
  readonly deletedAt: string | null;
}
export const consumer: Parser<Consumer> = obj<Consumer>({
  id: str,
  name: str,
  description: strOrNull,
  status: str,
  deletedAt: withDefault(strOrNull, null),
});

export interface M2mSource {
  readonly id: string;
  readonly name: string;
  readonly audience: string;
  readonly status: string;
  readonly deletedAt: string | null;
}
export const m2mSource: Parser<M2mSource> = obj<M2mSource>({
  id: str,
  name: str,
  audience: str,
  status: str,
  deletedAt: withDefault(strOrNull, null),
});

export interface ClientProfile {
  readonly id: string;
  readonly name: string;
  readonly status: string;
  readonly deletedAt: string | null;
}
export const clientProfile: Parser<ClientProfile> = obj<ClientProfile>({
  id: str,
  name: str,
  status: withDefault(str, "active"),
  deletedAt: withDefault(strOrNull, null),
});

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
  readonly deletedAt: string | null;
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
  deletedAt: withDefault(strOrNull, null),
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
  /** Verificados / emitidos de las últimas 24 h (0..1); `null` sin emisiones. */
  readonly verifiedRate: number | null;
  readonly deletedAt: string | null;
  /** Configuración pública del sitio (de acá salen proveedor y modo). */
  readonly config: Json;
}
export const captchaSite: Parser<CaptchaSite> = obj<CaptchaSite>({
  id: str,
  name: str,
  siteKey: str,
  allowedHosts: strings,
  status: str,
  hasGatewaySecret: bool,
  secretGraceUntil: strOrNull,
  verifiedRate: withDefault(numOrNull, null),
  deletedAt: withDefault(strOrNull, null),
  config: withDefault(record, {}),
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

/** Cambio de datos asociado a un evento por `traceId` (vista unificada; sin secretos). */
export interface DataChange {
  readonly seq: number;
  readonly table: string;
  readonly recordId: string | null;
  readonly operation: string;
  readonly version: number | null;
  readonly changedColumns: readonly string[];
  readonly actor: string;
}
export const dataChange: Parser<DataChange> = obj<DataChange>({
  seq: num,
  table: str,
  recordId: strOrNull,
  operation: str,
  version: numOrNull,
  changedColumns: withDefault(strings, []),
  actor: str,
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
  /** Código del catálogo y texto legible generado por el servidor (i18n). */
  readonly code: string;
  readonly name: string;
  readonly description: string;
  readonly traceId: string | null;
  readonly dataChanges: readonly DataChange[];
}
export const auditEvent: Parser<AuditEvent> = (v) => {
  const base = obj<{
    seq: number;
    at: string;
    actor: string;
    action: string;
    resource: string;
    outcome: string;
    reason: string;
    hash: string;
  }>({
    seq: num,
    at: str,
    actor: str,
    action: str,
    resource: str,
    outcome: str,
    reason: str,
    hash: str,
  })(v);
  if (base === undefined) return undefined;
  const r = record(v);
  const changes = Array.isArray(r?.dataChanges)
    ? (r.dataChanges as unknown[]).flatMap((c) => {
        const parsed = dataChange(c);
        return parsed === undefined ? [] : [parsed];
      })
    : [];
  return {
    ...base,
    code: str(r?.code) ?? "",
    name: str(r?.name) ?? base.action,
    description: str(r?.description) ?? "",
    traceId: strOrNull(r?.traceId) ?? null,
    dataChanges: changes,
  };
};

/** Entrada del log de auditoría de datos, con el antes y el después (sin secretos: redactados). */
export interface DataAuditEntry {
  readonly seq: number;
  readonly at: string;
  readonly table: string;
  readonly recordId: string;
  readonly recordPublicId: string | null;
  readonly operation: string;
  readonly version: number | null;
  readonly changedColumns: readonly string[];
  readonly oldData: Json | null;
  readonly newData: Json | null;
  readonly actor: string;
  readonly reason: string | null;
  readonly traceId: string | null;
}
export const dataAuditEntry: Parser<DataAuditEntry> = obj<DataAuditEntry>({
  seq: num,
  at: str,
  table: str,
  recordId: str,
  recordPublicId: withDefault(strOrNull, null),
  operation: str,
  version: withDefault(numOrNull, null),
  changedColumns: withDefault(strings, []),
  oldData: (v) => record(v) ?? null,
  newData: (v) => record(v) ?? null,
  actor: str,
  reason: withDefault(strOrNull, null),
  traceId: withDefault(strOrNull, null),
});

export type DataAuditVerification =
  | {
      readonly ok: true;
      readonly auditEvents: number;
      readonly dataRows: number;
      readonly anchorsChecked: number;
    }
  | { readonly ok: false; readonly code: string };
export const dataAuditVerification: Parser<DataAuditVerification> = (v) => {
  const r = record(v);
  if (r?.ok === true && typeof r.auditEvents === "number" && typeof r.dataRows === "number") {
    return {
      ok: true,
      auditEvents: r.auditEvents,
      dataRows: r.dataRows,
      anchorsChecked: typeof r.anchorsChecked === "number" ? r.anchorsChecked : 0,
    };
  }
  if (r?.ok === false && typeof r.code === "string") return { ok: false, code: r.code };
  return undefined;
};

/** Resultado de verificar las master keys: solo versión, estado, KCV y veredicto (nunca material). */
export interface MasterKeyCheck {
  readonly version: number;
  readonly state: string;
  readonly kcv: string;
  readonly ok: boolean;
}
export const masterKeyCheck: Parser<MasterKeyCheck> = obj<MasterKeyCheck>({
  version: num,
  state: str,
  kcv: str,
  ok: bool,
});

/** Proveedor de notificación configurado en base. El secreto es de solo escritura. */
export interface NotificationProvider {
  readonly id: string;
  readonly channel: "sms" | "email";
  readonly type: string;
  readonly name: string;
  readonly priority: number;
  readonly status: string;
  readonly settings: Json;
  readonly secretConfigured: boolean;
  readonly deletedAt: string | null;
}
export const notificationProvider: Parser<NotificationProvider> = obj<NotificationProvider>({
  id: str,
  channel: (v) => (v === "sms" || v === "email" ? v : undefined),
  type: str,
  name: str,
  priority: num,
  status: str,
  settings: (v) => record(v) ?? {},
  secretConfigured: withDefault(bool, false),
  deletedAt: withDefault(strOrNull, null),
});

/** Política de login: lo guardado, lo efectivo y los valores de entorno (el piso). */
export interface PolicyView {
  readonly configured: Readonly<Record<string, number>>;
  readonly effective: Readonly<Record<string, number>>;
  readonly defaults: Readonly<Record<string, number>>;
}
const numbers = (v: unknown): Readonly<Record<string, number>> | undefined => {
  const r = record(v);
  if (r === undefined) return undefined;
  return Object.fromEntries(
    Object.entries(r).filter((e): e is [string, number] => typeof e[1] === "number"),
  );
};
export const policyView: Parser<PolicyView> = obj<PolicyView>({
  configured: (v) => numbers(v) ?? {},
  effective: numbers,
  defaults: numbers,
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
  readonly status: string;
  readonly deletedAt: string | null;
  /** Configuración no secreta (el secreto nunca se devuelve: solo `hasSecret`). */
  readonly config: Json;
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
  status: withDefault(str, "active"),
  deletedAt: withDefault(strOrNull, null),
  config: (v) => record(v) ?? {},
});

export interface SourcePreset {
  readonly id: "google" | "apple";
  readonly name: string;
  readonly fields: readonly {
    readonly key: string;
    readonly required: boolean;
    readonly kind: "text" | "list" | "secret" | "boolean";
  }[];
  readonly outboundHosts: readonly string[];
}
const presetField: Parser<SourcePreset["fields"][number]> = obj<SourcePreset["fields"][number]>({
  key: str,
  required: bool,
  kind: (v) => (v === "text" || v === "list" || v === "secret" || v === "boolean" ? v : undefined),
});
export const sourcePreset: Parser<SourcePreset> = obj<SourcePreset>({
  id: (v) => (v === "google" || v === "apple" ? v : undefined),
  name: str,
  fields: arrayOf(presetField),
  outboundHosts: strings,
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

// ---------------------------------------------------------------- administración restante (14f)

export interface OAuthSecret {
  readonly generation: number;
  readonly hint: string;
  readonly status: string;
  readonly graceUntil: string | null;
}
const oauthSecret: Parser<OAuthSecret> = obj<OAuthSecret>({
  generation: num,
  hint: str,
  status: str,
  graceUntil: withDefault(strOrNull, null),
});

export interface OAuthJwk {
  readonly kid: string;
  readonly alg: string;
  readonly status: string;
  readonly expiresAt: string | null;
}
const oauthJwk: Parser<OAuthJwk> = obj<OAuthJwk>({
  kid: str,
  alg: str,
  status: str,
  expiresAt: withDefault(strOrNull, null),
});

export interface OAuthClient {
  readonly id: string;
  readonly clientId: string;
  readonly name: string;
  readonly type: string;
  /** `web` o `native` (RFC 8252). */
  readonly applicationType: string;
  readonly trustedFirstParty: boolean;
  readonly status: string;
  readonly deletedAt: string | null;
  readonly redirectUris: readonly string[];
  readonly allowedOrigins: readonly string[];
  readonly grantTypes: readonly string[];
  readonly scopes: readonly string[];
  readonly audiences: readonly string[];
  readonly tokenEndpointAuthMethod: string;
  /** Perfil de firma de tokens propio; `null` hereda el del tenant. */
  readonly tokenProfile: string | null;
  /** Política MFA propia del cliente; `null` = no aporta (rigen tenant y roles). */
  readonly mfa: { readonly mode: string | null; readonly allowedFactors: readonly string[] } | null;
  /** Atestación de app del login nativo (20c); `null` = apagada. */
  readonly attestation: ClientAttestationView | null;
  readonly secrets: readonly OAuthSecret[];
  readonly jwks: readonly OAuthJwk[];
  /** Atributos extensibles declarados por el tenant (oleada 22). */
  readonly attributes: Json;
}
export interface ClientAttestationView {
  readonly mode: string;
  readonly android: {
    readonly packageName: string;
    readonly certSha256: readonly string[];
    readonly requireDeviceIntegrity: string;
    readonly requirePlayRecognized: boolean;
  } | null;
  readonly ios: {
    readonly teamId: string;
    readonly bundleId: string;
    readonly environment: string;
  } | null;
}

function clientAttestation(v: unknown): ClientAttestationView | undefined {
  const r = record(v);
  const mode = str(r?.mode);
  if (r === undefined || mode === undefined) return undefined;
  const a = record(r.android);
  const i = record(r.ios);
  return {
    mode,
    android:
      a === undefined
        ? null
        : {
            packageName: str(a.packageName) ?? "",
            certSha256: strings(a.certSha256) ?? [],
            requireDeviceIntegrity: str(a.requireDeviceIntegrity) ?? "device",
            requirePlayRecognized: a.requirePlayRecognized !== false,
          },
    ios:
      i === undefined
        ? null
        : {
            teamId: str(i.teamId) ?? "",
            bundleId: str(i.bundleId) ?? "",
            environment: str(i.environment) ?? "production",
          },
  };
}

export const oauthClient: Parser<OAuthClient> = obj<OAuthClient>({
  id: str,
  clientId: str,
  name: str,
  type: str,
  applicationType: withDefault(str, "web"),
  trustedFirstParty: withDefault(bool, false),
  status: str,
  deletedAt: withDefault(strOrNull, null),
  redirectUris: withDefault(strings, []),
  allowedOrigins: withDefault(strings, []),
  grantTypes: withDefault(strings, []),
  scopes: withDefault(strings, []),
  audiences: withDefault(strings, []),
  tokenEndpointAuthMethod: str,
  tokenProfile: withDefault(strOrNull, null),
  mfa: withDefault<OAuthClient["mfa"]>((v) => {
    const r = record(v);
    return r === undefined
      ? undefined
      : {
          mode: str(r.mode) ?? null,
          allowedFactors: strings(r.allowedFactors) ?? [],
        };
  }, null),
  attestation: withDefault<OAuthClient["attestation"]>(clientAttestation, null),
  secrets: withDefault(arrayOf(oauthSecret), []),
  jwks: withDefault(arrayOf(oauthJwk), []),
  attributes: withDefault(record, {}),
});

export interface TrustedIssuer {
  readonly id: string;
  readonly issuer: string;
  readonly status: string;
  readonly deletedAt: string | null;
  readonly allowedAlgs: readonly string[];
  readonly allowedAudiences: readonly string[];
  readonly allowedClientIds: readonly string[];
  readonly subjectClaim: string;
  readonly identitySourceId: string | null;
  readonly keyCount: number;
}
export const trustedIssuer: Parser<TrustedIssuer> = (v) => {
  const r = record(v);
  const base = obj<Omit<TrustedIssuer, "keyCount">>({
    id: str,
    issuer: str,
    status: str,
    deletedAt: withDefault(strOrNull, null),
    allowedAlgs: withDefault(strings, []),
    allowedAudiences: withDefault(strings, []),
    allowedClientIds: withDefault(strings, []),
    subjectClaim: withDefault(str, "sub"),
    identitySourceId: withDefault(strOrNull, null),
  })(v);
  if (base === undefined) return undefined;
  const keys = record(r?.jwks)?.keys;
  return { ...base, keyCount: Array.isArray(keys) ? keys.length : 0 };
};

export interface Webhook {
  readonly id: string;
  readonly name: string;
  readonly url: string;
  readonly events: readonly string[];
  readonly status: string;
  readonly deletedAt: string | null;
  readonly secretGeneration: number;
  readonly lastStatus: number | null;
  readonly lastDeliveryAt: string | null;
}
export const webhook: Parser<Webhook> = obj<Webhook>({
  id: str,
  name: str,
  url: str,
  events: withDefault(strings, []),
  status: str,
  deletedAt: withDefault(strOrNull, null),
  secretGeneration: withDefault(num, 1),
  lastStatus: withDefault(numOrNull, null),
  lastDeliveryAt: withDefault(strOrNull, null),
});

/** Catálogo cerrado de eventos suscribibles (`GET .../webhooks/events`). */
export interface WebhookCatalog {
  readonly events: readonly string[];
  readonly wildcards: readonly string[];
}
export const webhookCatalog: Parser<WebhookCatalog> = (v) => {
  const r = record(v);
  const list = r?.events;
  const wild = strings(r?.wildcards);
  if (!Array.isArray(list) || wild === undefined) return undefined;
  const events = list.flatMap((e) => {
    const t = str(record(e)?.type);
    return t === undefined ? [] : [t];
  });
  return { events, wildcards: wild };
};

/** Una entrega de un evento a un webhook (historial). */
export interface WebhookDelivery {
  readonly id: string;
  readonly eventId: string;
  readonly type: string;
  readonly status: string;
  readonly attempts: number;
  readonly nextAttemptAt: string | null;
  readonly lastAttemptAt: string | null;
  readonly lastStatus: number | null;
  readonly lastError: string | null;
  readonly manual: boolean;
  readonly createdAt: string;
}
export const webhookDelivery: Parser<WebhookDelivery> = obj<WebhookDelivery>({
  id: str,
  eventId: str,
  type: str,
  status: str,
  attempts: withDefault(num, 0),
  nextAttemptAt: withDefault(strOrNull, null),
  lastAttemptAt: withDefault(strOrNull, null),
  lastStatus: withDefault(numOrNull, null),
  lastError: withDefault(strOrNull, null),
  manual: withDefault(bool, false),
  createdAt: str,
});

/** Detalle: la entrega y el cuerpo del evento (texto, sin firma ni cabeceras). */
export interface WebhookDeliveryDetail {
  readonly delivery: WebhookDelivery;
  readonly payload: Readonly<Record<string, unknown>> | null;
}
export const webhookDeliveryDetail: Parser<WebhookDeliveryDetail> = (v) => {
  const delivery = webhookDelivery(v);
  if (delivery === undefined) return undefined;
  return { delivery, payload: record(record(v)?.payload) ?? null };
};

/** Clave de firma que el servidor devuelve UNA vez (alta, rotación o restore de un webhook). */
export interface SigningKeyOnce {
  readonly kid: string;
  readonly key: string;
}
export const signingKeyOnce: Parser<SigningKeyOnce> = obj<SigningKeyOnce>({ kid: str, key: str });

export interface SigningKey {
  readonly kid: string;
  readonly alg: string;
  readonly state: string;
  readonly activatedAt: string;
  readonly retiredAt: string | null;
  readonly verifyUntil: string | null;
  readonly published: boolean;
}
export const signingKey: Parser<SigningKey> = obj<SigningKey>({
  kid: str,
  alg: str,
  state: str,
  activatedAt: str,
  retiredAt: withDefault(strOrNull, null),
  verifyUntil: withDefault(strOrNull, null),
  published: withDefault(bool, false),
});

export interface PurgeOutcome {
  readonly purged: boolean;
  readonly counts: Readonly<Record<string, number>>;
}
export const purgeOutcome: Parser<PurgeOutcome> = (v) => {
  const r = record(v);
  if (typeof r?.purged !== "boolean") return undefined;
  return { purged: r.purged, counts: numbers(r.counts) ?? {} };
};

export interface MakerPolicy {
  readonly enabled: boolean;
  readonly source: string;
  readonly actions: readonly string[];
  readonly available: readonly string[];
  readonly mandatory: readonly string[];
}
export const makerPolicy: Parser<MakerPolicy> = obj<MakerPolicy>({
  enabled: bool,
  source: withDefault(str, "environment"),
  actions: withDefault(strings, []),
  available: withDefault(strings, []),
  mandatory: withDefault(strings, []),
});

export interface MapRule {
  readonly id: string;
  readonly attribute: string;
  readonly operator: string;
  readonly pattern: string;
  readonly action: string;
  readonly target: string;
  readonly claimValue: string | null;
  readonly priority: number;
  readonly enabled: boolean;
  readonly status: string;
  readonly deletedAt: string | null;
}
export const mapRule: Parser<MapRule> = obj<MapRule>({
  id: str,
  attribute: str,
  operator: str,
  pattern: str,
  action: str,
  target: str,
  claimValue: withDefault(strOrNull, null),
  priority: withDefault(num, 100),
  enabled: bool,
  status: withDefault(str, "active"),
  deletedAt: withDefault(strOrNull, null),
});

// Recursos (APIs) del integrador y su catálogo de permisos (oleada 18b).
export interface ResourcePermission {
  readonly id: string;
  readonly key: string;
  /** Descripción por idioma (`es`, `en`, `pt`); cualquiera puede faltar. */
  readonly description: Readonly<Record<string, string>> | null;
}
const resourcePermission: Parser<ResourcePermission> = obj<ResourcePermission>({
  id: str,
  key: str,
  description: (v) => {
    const r = record(v);
    if (r === undefined) return null;
    const out: Record<string, string> = {};
    for (const [lang, text] of Object.entries(r)) {
      if (typeof text === "string") out[lang] = text;
    }
    return out;
  },
});

export interface Resource {
  readonly id: string;
  readonly identifier: string;
  readonly name: string;
  readonly description: string | null;
  readonly status: string;
  readonly deletedAt: string | null;
  readonly permissionsCount: number;
  /** Solo en el detalle. */
  readonly permissions: readonly ResourcePermission[];
  /** Atributos extensibles declarados por el tenant (oleada 22). */
  readonly attributes: Json;
}
export const resource: Parser<Resource> = obj<Resource>({
  id: str,
  identifier: str,
  name: str,
  description: withDefault(strOrNull, null),
  status: str,
  deletedAt: withDefault(strOrNull, null),
  permissionsCount: withDefault(num, 0),
  permissions: withDefault(arrayOf(resourcePermission), []),
  attributes: withDefault(record, {}),
});

/** Documento legal versionado del tenant (términos o privacidad). */
export interface LegalDocument {
  readonly id: string;
  readonly type: string;
  readonly version: number;
  readonly required: boolean;
  readonly effectiveFrom: string;
  /** `{ es?, en?, pt? }` con `{ url?, text? }` por idioma. */
  readonly content: Json;
  /** `current` | `scheduled` | `superseded` | `deleted`. */
  readonly state: string;
  readonly deletedAt: string | null;
  readonly acceptedCount: number;
}
export const legalDocument: Parser<LegalDocument> = obj<LegalDocument>({
  id: str,
  type: str,
  version: num,
  required: bool,
  effectiveFrom: str,
  content: withDefault(record, {}),
  state: str,
  deletedAt: withDefault(strOrNull, null),
  acceptedCount: withDefault(num, 0),
});

/** Persona que aceptó una versión (solo con el permiso `legal:users`). */
export interface LegalAcceptance {
  readonly userId: string;
  readonly email: string;
  readonly acceptedAt: string;
  readonly via: string;
}
export const legalAcceptance: Parser<LegalAcceptance> = obj<LegalAcceptance>({
  userId: str,
  email: str,
  acceptedAt: str,
  via: str,
});

export interface RoleGrant {
  readonly roleId: string;
  readonly roleName: string;
  readonly permissions: readonly string[];
}
export const roleGrant: Parser<RoleGrant> = obj<RoleGrant>({
  roleId: str,
  roleName: str,
  permissions: strings,
});

/** Permisos de un recurso asignados a un cliente M2M (20e). */
export interface ClientGrant {
  readonly clientId: string;
  readonly clientName: string;
  readonly permissions: readonly string[];
}
export const clientGrant: Parser<ClientGrant> = obj<ClientGrant>({
  clientId: str,
  clientName: str,
  permissions: strings,
});

/** Permisos de recursos asignados a un cliente, agrupados por recurso (20f; solo lectura). */
export interface ClientResourcePermissions {
  readonly resourceId: string;
  readonly identifier: string;
  readonly name: string;
  readonly permissions: readonly string[];
}
export const clientResourcePermissions: Parser<ClientResourcePermissions> =
  obj<ClientResourcePermissions>({
    resourceId: str,
    identifier: str,
    name: str,
    permissions: strings,
  });

// ------------------------------------------------------------------ atributos extensibles (oleada 22)

export const ATTRIBUTE_ENTITIES = [
  "user",
  "tenant",
  "membership",
  "client",
  "role",
  "resource",
] as const;
export type AttributeEntity = (typeof ATTRIBUTE_ENTITIES)[number];

export const ATTRIBUTE_TYPES = [
  "string",
  "number",
  "integer",
  "boolean",
  "date",
  "enum",
  "string_list",
] as const;
export type AttributeType = (typeof ATTRIBUTE_TYPES)[number];

/** Definición de un campo extensible (la forma que devuelve `/attribute-definitions`). */
export interface AttributeDefinition {
  readonly id: string;
  readonly entity: string;
  readonly key: string;
  readonly label: Readonly<Record<string, string>>;
  readonly type: string;
  readonly required: boolean;
  readonly defaultValue: unknown;
  readonly maxLength: number | null;
  readonly min: number | null;
  readonly max: number | null;
  readonly pattern: string | null;
  readonly options: readonly string[];
  readonly editableBy: string;
  readonly pii: boolean;
  readonly claim: { readonly name: string; readonly scope: string } | null;
  readonly position: number;
  readonly deletedAt: string | null;
}
export const attributeDefinition: Parser<AttributeDefinition> = obj<AttributeDefinition>({
  id: str,
  entity: str,
  key: str,
  label: withDefault((v) => {
    const r = record(v);
    if (r === undefined) return undefined;
    return Object.fromEntries(
      Object.entries(r).flatMap(([k, x]) => (typeof x === "string" ? [[k, x]] : [])),
    );
  }, {}),
  type: str,
  required: withDefault(bool, false),
  defaultValue: (v) => v ?? null,
  maxLength: withDefault(numOrNull, null),
  min: withDefault(numOrNull, null),
  max: withDefault(numOrNull, null),
  pattern: withDefault(strOrNull, null),
  options: withDefault(strings, []),
  editableBy: withDefault(str, "admin"),
  pii: withDefault(bool, false),
  claim: withDefault<AttributeDefinition["claim"]>((v) => {
    if (v === null) return null;
    const r = record(v);
    const name = r === undefined ? undefined : str(r.name);
    const scope = r === undefined ? undefined : str(r.scope);
    return name === undefined || scope === undefined ? undefined : { name, scope };
  }, null),
  position: withDefault(num, 100),
  deletedAt: withDefault(strOrNull, null),
});

/** Proveedor y modo del widget según la configuración del sitio (con los defaults del servidor). */
export const siteProvider = (site: Pick<CaptchaSite, "config">): string => {
  const gateway = record(site.config.gateway);
  return str(gateway?.provider) ?? "local";
};
export const siteMode = (site: Pick<CaptchaSite, "config">): string =>
  str(record(site.config.widget)?.mode) ?? "managed";
