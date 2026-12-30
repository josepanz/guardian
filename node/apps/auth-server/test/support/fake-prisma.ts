// Doble en memoria de PrismaService para tests sin base de datos. Implementa SOLO la superficie
// que usa el servidor (claves de firma, master keys, auditoría, flujo OAuth, $transaction y el
// advisory lock). Patrón: fake con la misma forma — los tests ejercitan el código real de los
// repositorios y servicios, no mocks por método.
import { randomUUID } from "node:crypto";
import { currentAuditContext } from "../../src/core/prisma/audit-context";
import type { PrismaService } from "../../src/core/prisma/prisma.service";

type Row = Record<string, unknown> & { id?: string };

interface Cond {
  gt?: Date | string;
  gte?: number | Date | string;
  lt?: Date | string;
  lte?: Date | string;
  in?: unknown[];
  not?: unknown;
  has?: unknown;
  contains?: string;
  startsWith?: string;
  path?: readonly string[];
  equals?: unknown;
  array_contains?: readonly unknown[];
}

const same = (a: unknown, b: unknown): boolean =>
  a instanceof Date && b instanceof Date
    ? a.getTime() === b.getTime()
    : (a ?? null) === (b ?? null);

const asNum = (v: unknown): number | undefined =>
  v instanceof Date
    ? v.getTime()
    : typeof v === "number"
      ? v
      : typeof v === "bigint"
        ? Number(v)
        : undefined;

/** Comparación de cadenas (cursores por id UUID v7, que ordenan por tiempo). */
function compareStrings(op: string, value: unknown, limit: unknown): boolean | undefined {
  if (typeof value !== "string" || typeof limit !== "string") return undefined;
  if (op === "gt") return value > limit;
  if (op === "gte") return value >= limit;
  if (op === "lt") return value < limit;
  return value <= limit;
}

function matchesCond(value: unknown, cond: unknown): boolean {
  if (cond === null || typeof cond !== "object" || cond instanceof Date) return same(value, cond);
  const c = cond as Cond;
  // Filtro JSON de Prisma (`path` + `equals` | `array_contains`), como lo parametriza PostgreSQL.
  if (c.path !== undefined) {
    const inner = (value as Record<string, unknown> | null)?.[c.path[0] ?? ""];
    if (c.array_contains !== undefined) {
      return Array.isArray(inner) && c.array_contains.every((x) => inner.includes(x));
    }
    return inner !== undefined && JSON.stringify(inner) === JSON.stringify(c.equals);
  }
  if (c.in !== undefined && !c.in.some((x) => same(value, x))) return false;
  if (c.not !== undefined && matchesCond(value, c.not)) return false;
  if (c.has !== undefined && !(Array.isArray(value) && value.includes(c.has))) return false;
  if (c.contains !== undefined && !(typeof value === "string" && value.includes(c.contains))) {
    return false;
  }
  if (
    c.startsWith !== undefined &&
    !(typeof value === "string" && value.startsWith(c.startsWith))
  ) {
    return false;
  }
  const n = asNum(value);
  for (const [op, limit] of [
    ["gt", c.gt],
    ["gte", c.gte],
    ["lt", c.lt],
    ["lte", c.lte],
  ] as const) {
    if (limit === undefined) continue;
    const text = compareStrings(op, value, limit);
    if (text !== undefined) {
      if (!text) return false;
      continue;
    }
    const l = asNum(limit);
    if (n === undefined || l === undefined) return false;
    if (op === "gt" && !(n > l)) return false;
    if (op === "gte" && !(n >= l)) return false;
    if (op === "lt" && !(n < l)) return false;
    if (op === "lte" && !(n <= l)) return false;
  }
  return true;
}

function matches(row: Row, where: Record<string, unknown> | undefined): boolean {
  if (where === undefined) return true;
  for (const [key, cond] of Object.entries(where)) {
    if (key === "AND") {
      const list = Array.isArray(cond)
        ? (cond as Record<string, unknown>[])
        : [cond as Record<string, unknown>];
      if (!list.every((w) => matches(row, w))) return false;
      continue;
    }
    if (key === "NOT") {
      if (matches(row, cond as Record<string, unknown>)) return false;
      continue;
    }
    if (key === "OR") {
      if (!(cond as Record<string, unknown>[]).some((w) => matches(row, w))) return false;
      continue;
    }
    // Clave única compuesta de Prisma (`userId_clientId: { userId, clientId }`).
    if (!(key in row) && cond !== null && typeof cond === "object" && key.includes("_")) {
      if (!matches(row, cond as Record<string, unknown>)) return false;
      continue;
    }
    if (!matchesCond(row[key], cond)) return false;
  }
  return true;
}

function sortRows(rows: Row[], orderBy: unknown): Row[] {
  const list = Array.isArray(orderBy) ? orderBy : orderBy === undefined ? [] : [orderBy];
  return [...rows].sort((a, b) => {
    for (const o of list as Record<string, "asc" | "desc">[]) {
      for (const [field, dir] of Object.entries(o)) {
        const x = a[field];
        const y = b[field];
        const cmp =
          asNum(x) !== undefined && asNum(y) !== undefined
            ? (asNum(x) ?? 0) - (asNum(y) ?? 0)
            : String(x).localeCompare(String(y));
        if (cmp !== 0) return dir === "desc" ? -cmp : cmp;
      }
    }
    return 0;
  });
}

/** Aplica un `data` de Prisma, con soporte de `{ increment: n }`. */
function applyData(row: Row, data: Row): void {
  for (const [k, v] of Object.entries(data)) {
    // `Prisma.DbNull` / `Prisma.JsonNull` equivalen a NULL en la columna.
    if (v !== null && typeof v === "object" && v.constructor.name.includes("Null")) {
      row[k] = null;
    } else if (v !== null && typeof v === "object" && !(v instanceof Date) && "increment" in v) {
      row[k] = (typeof row[k] === "number" ? row[k] : 0) + Number(v.increment);
    } else {
      row[k] = v;
    }
  }
}

const nanoid = (): string => randomUUID().replaceAll("-", "").slice(0, 21);

/** Reloj del fake: los tests lo alinean con el `FakeClock` para que `createdAt` sea coherente. */
let fakeNow: () => Date = () => new Date();
export function setFakeNow(now: () => Date): void {
  fakeNow = now;
}

class Table {
  readonly rows: Row[] = [];
  constructor(
    private readonly uniques: readonly (readonly string[])[] = [],
    private readonly onCreate?: (row: Row) => void,
    private readonly defaults: () => Row = () => ({}),
    /** Emula el trigger de auditoría: corre después de cada update (`aud_version`, `changed_reason`). */
    private readonly onUpdate?: (row: Row) => void,
  ) {}

  findFirst(args?: { where?: Record<string, unknown>; orderBy?: unknown }): Promise<Row | null> {
    const found = sortRows(
      this.rows.filter((r) => matches(r, args?.where)),
      args?.orderBy,
    );
    return Promise.resolve(found[0] ?? null);
  }

  findMany(args?: {
    where?: Record<string, unknown>;
    orderBy?: unknown;
    take?: number;
  }): Promise<Row[]> {
    const found = sortRows(
      this.rows.filter((r) => matches(r, args?.where)),
      args?.orderBy,
    );
    return Promise.resolve(args?.take === undefined ? found : found.slice(0, args.take));
  }

  count(args?: { where?: Record<string, unknown>; take?: number }): Promise<number> {
    const n = this.rows.filter((r) => matches(r, args?.where)).length;
    return Promise.resolve(Math.min(n, args?.take ?? n));
  }

  /** `groupBy` de una sola columna con `_count._all`, ordenado por la cuenta descendente. */
  groupBy(args: {
    by: readonly string[];
    where?: Record<string, unknown>;
    take?: number;
  }): Promise<Row[]> {
    const field = args.by[0] ?? "";
    const counts = new Map<unknown, number>();
    for (const r of this.rows) {
      if (matches(r, args.where)) counts.set(r[field], (counts.get(r[field]) ?? 0) + 1);
    }
    const out = [...counts]
      .sort((a, b) => b[1] - a[1])
      .map(([value, n]): Row => ({ [field]: value, _count: { _all: n } }));
    return Promise.resolve(out.slice(0, args.take ?? out.length));
  }

  create(args: { data: Row }): Promise<Row> {
    for (const cols of this.uniques) {
      // Igual que PostgreSQL: un NULL en una columna única no choca con otro NULL.
      const unique = cols.every((c) => args.data[c] !== undefined && args.data[c] !== null);
      // Los únicos de nombre/clave son parciales (`WHERE deleted_at IS NULL`): lo borrado no choca.
      const clash = this.rows.some(
        (r) => (r.deletedAt ?? null) === null && cols.every((c) => r[c] === args.data[c]),
      );
      if (unique && clash) {
        return Promise.reject(Object.assign(new Error("Unique constraint"), { code: "P2002" }));
      }
    }
    const now = fakeNow();
    const row: Row = {
      id: randomUUID(),
      retiredAt: null,
      verifyUntil: null,
      createdAt: now,
      updatedAt: now,
      ...this.defaults(),
      ...args.data,
    };
    this.rows.push(row);
    this.onCreate?.(row);
    return Promise.resolve(row);
  }

  update(args: { where: Record<string, unknown>; data: Row }): Promise<Row> {
    const row = this.rows.find((r) => matches(r, args.where));
    if (row === undefined) return Promise.reject(new Error("not found"));
    applyData(row, args.data);
    this.onUpdate?.(row);
    return Promise.resolve(row);
  }

  updateMany(args: { where: Record<string, unknown>; data: Row }): Promise<{ count: number }> {
    const hit = this.rows.filter((r) => matches(r, args.where));
    for (const r of hit) {
      applyData(r, args.data);
      this.onUpdate?.(r);
    }
    return Promise.resolve({ count: hit.length });
  }

  delete(args: { where: Record<string, unknown> }): Promise<Row> {
    const idx = this.rows.findIndex((r) => matches(r, args.where));
    const [gone] = idx < 0 ? [] : this.rows.splice(idx, 1);
    return gone === undefined ? Promise.reject(new Error("not found")) : Promise.resolve(gone);
  }

  deleteMany(args?: { where?: Record<string, unknown> }): Promise<{ count: number }> {
    const keep = this.rows.filter((r) => !matches(r, args?.where));
    const count = this.rows.length - keep.length;
    this.rows.splice(0, this.rows.length, ...keep);
    return Promise.resolve({ count });
  }

  async createMany(args: { data: Row[] }): Promise<{ count: number }> {
    for (const data of args.data) await this.create({ data });
    return { count: args.data.length };
  }

  upsert(args: { where: Record<string, unknown>; create: Row; update: Row }): Promise<Row> {
    const row = this.rows.find((r) => matches(r, args.where));
    if (row !== undefined) return Promise.resolve(Object.assign(row, args.update));
    return this.create({ data: args.create });
  }
}

export class FakePrisma {
  readonly tenant = new Table([["slug"]], undefined, () => ({
    publicId: nanoid(),
    status: "active",
    deletedAt: null,
    settings: null,
    tokenProfile: "classic",
    attributes: {},
  }));
  readonly client = new Table([["clientId"]], undefined, () => ({
    attributes: {},
    publicId: nanoid(),
    status: "active",
    deletedAt: null,
    applicationType: "web",
    trustedFirstParty: false,
    redirectUris: [],
    postLogoutRedirectUris: [],
    allowedOrigins: [],
    grantTypes: [],
    scopes: [],
    audiences: [],
    tokenEndpointAuthMethod: "none",
    requireConsent: false,
    dpopRequired: false,
    cookieSession: false,
    tokenProfile: null,
    accessTokenTtlSeconds: 600,
    refreshAbsoluteTtlSeconds: 2_592_000,
    refreshIdleTtlSeconds: 604_800,
  }));
  readonly clientSecret = new Table([], undefined, () => ({
    status: "active",
    graceUntil: null,
    expiresAt: null,
  }));
  readonly clientJwk = new Table([["clientId", "kid"]], undefined, () => ({
    status: "active",
    expiresAt: null,
  }));
  readonly apiClient = new Table([["clientId"]], undefined, () => ({
    publicId: nanoid(),
    status: "active",
    deletedAt: null,
    allowedAuthModes: [],
    allowedIps: [],
    scopes: [],
    rateLimitPerMinute: 60,
    burst: 10,
    secretGeneration: 0,
    profileId: null,
    oauthClientId: null,
    statusReason: null,
    statusChangedBy: null,
    statusChangedAt: null,
    lastUsedAt: null,
    expiresAt: null,
  }));
  readonly clientProfile = new Table([["tenantId", "name"]], undefined, () => ({
    publicId: nanoid(),
    description: null,
    allowedAuthModes: [],
    allowedTokenAuthMethods: [],
    defaultScopes: [],
    requireIp: false,
    rateLimitPerMinute: null,
    burst: null,
    requireExpiry: false,
    maxExpiryDays: null,
    enabled: true,
    deletedAt: null,
  }));
  readonly consumer = new Table([["tenantId", "name"]], undefined, () => ({
    publicId: nanoid(),
    description: null,
    status: "active",
    deletedAt: null,
  }));
  readonly source = new Table(
    [
      ["tenantId", "name"],
      ["tenantId", "audience"],
    ],
    undefined,
    () => ({
      publicId: nanoid(),
      status: "active",
      deletedAt: null,
    }),
  );
  /** `seq` autoincremental (bigserial) del feed de revocaciones. */
  private credentialEventSeq = 0n;
  readonly credentialEvent = new Table(
    [],
    (row) => {
      this.credentialEventSeq += 1n;
      row.seq = this.credentialEventSeq;
    },
    () => ({ kid: null, reason: "" }),
  );
  readonly apiCredential = new Table([["kid"]], undefined, () => ({
    kid: null,
    env: null,
    masterKeyVersion: null,
    lookupHash: null,
    publicJwk: null,
    hint: null,
    status: "active",
    graceUntil: null,
    expiresAt: null,
    generation: 1,
  }));
  readonly user = new Table([["tenantId", "email"]], undefined, () => ({
    publicId: nanoid(),
    status: "active",
    deletedAt: null,
    mappedClaims: {},
    attributes: {},
    emailVerified: false,
    failedLoginCount: 0,
    lockedUntil: null,
    lastLoginAt: null,
    displayName: null,
  }));
  readonly userCredential = new Table([["userId"]], undefined, () => ({
    mustChange: false,
    passwordChangedAt: fakeNow(),
  }));
  readonly session = new Table([], undefined, () => ({
    publicId: nanoid(),
    revokedAt: null,
    amr: [],
    acr: null,
    clientId: null,
    authTime: fakeNow(),
    lastSeenAt: fakeNow(),
  }));
  readonly oAuthInteraction = new Table([["idHash"]], undefined, () => ({
    status: "pending",
    userId: null,
    sessionId: null,
    consented: false,
    pendingUserId: null,
    pendingAmr: [],
    pendingStepUp: false,
    mfaAttempts: 0,
    mfaChallenge: null,
    mfaChallengeExpiresAt: null,
  }));
  readonly authorizationCode = new Table([["codeHash"]], undefined, () => ({
    usedAt: null,
    nonce: null,
    audience: null,
    dpopJkt: null,
    codeChallengeMethod: "S256",
  }));
  readonly refreshToken = new Table([["tokenHash"]], undefined, () => ({
    usedAt: null,
    revokedAt: null,
    audience: null,
    dpopJkt: null,
    scope: "",
  }));
  readonly consentGrant = new Table([["userId", "clientId"]], undefined, () => ({
    revokedAt: null,
    scopes: [],
  }));
  readonly jtiRecord = new Table([["scope", "jti"]]);
  readonly deviceAuthorization = new Table(
    [["deviceCodeHash"], ["userCodeHash"]],
    undefined,
    () => ({
      status: "pending",
      claimedAt: null,
      sessionId: null,
      audience: null,
      lastPolledAt: null,
    }),
  );
  readonly parRequest = new Table([["requestUriHash"]], undefined, () => ({ usedAt: null }));
  readonly revokedToken = new Table([["jti"]]);
  readonly trustedIssuer = new Table([["tenantId", "issuer"]], undefined, () => ({
    publicId: nanoid(),
    status: "active",
    allowedAlgs: [],
    allowedAudiences: [],
    allowedClientIds: [],
    subjectClaim: "sub",
    requiredClaims: {},
    claimMapping: {},
    identitySourceId: null,
    deletedAt: null,
  }));
  readonly webhookEndpoint = new Table([["tenantId", "endpointId"]], undefined, () => ({
    publicId: nanoid(),
    status: "active",
    events: [],
    maxRetries: 5,
    backoffBaseMs: 500,
    backoffMaxMs: 30_000,
    secretGeneration: 1,
    lastStatus: null,
    lastDeliveryAt: null,
    deletedAt: null,
  }));
  /** `seq` autoincremental (bigserial) del outbox de eventos de negocio. */
  private webhookEventSeq = 0n;
  readonly webhookEvent = new Table(
    [],
    (row) => {
      this.webhookEventSeq += 1n;
      row.seq = this.webhookEventSeq;
    },
    () => ({ version: 1, subject: null }),
  );
  readonly webhookDelivery = new Table([], undefined, () => ({
    publicId: nanoid(),
    status: "pending",
    attempts: 0,
    nextAttemptAt: fakeNow(),
    lockedUntil: null,
    lastAttemptAt: null,
    deliveredAt: null,
    lastStatus: null,
    lastError: null,
    manual: false,
  }));
  readonly identitySourceMapRule = new Table([], undefined, () => ({
    publicId: nanoid(),
    enabled: true,
    deletedAt: null,
    priority: 100,
    claimValue: null,
  }));
  readonly emailRuleset = new Table([["tenantId", "code"]], undefined, () => ({
    publicId: nanoid(),
    description: null,
    mode: "allowlist",
    status: "active",
    version: 1,
    aliasPolicy: "allow",
    ownerClients: [],
    deletedAt: null,
  }));
  readonly emailRule = new Table([], undefined, () => ({
    publicId: nanoid(),
    caseSensitive: false,
    matchSubdomains: false,
    priority: 100,
    validFrom: null,
    validUntil: null,
    active: true,
    description: null,
    reason: null,
    deletedAt: null,
  }));
  readonly identitySource = new Table([["tenantId", "name"]], undefined, () => ({
    publicId: nanoid(),
    enabled: true,
    deletedAt: null,
    priority: 100,
    config: {},
    secretCiphertext: null,
    federatedMfaPolicy: "require_local_mfa",
  }));
  readonly identitySourceRule = new Table([], undefined, () => ({
    publicId: nanoid(),
    enabled: true,
    deletedAt: null,
    priority: 100,
  }));
  readonly userToken = new Table([["tokenHash"]], undefined, () => ({ usedAt: null }));
  readonly loginIpLock = new Table([["keyHash"]], undefined, () => ({
    failures: 0,
    lockedUntil: null,
  }));
  readonly ssoSession = new Table([["tokenHash"]], undefined, () => ({
    publicId: nanoid(),
    revokedAt: null,
    amr: [],
  }));
  readonly federationTransaction = new Table([["stateHash"]], undefined, () => ({ usedAt: null }));
  readonly role = new Table([["tenantId", "name"]], undefined, () => ({
    attributes: {},
    publicId: nanoid(),
    system: false,
    privileged: false,
    description: null,
    status: "active",
    deletedAt: null,
  }));
  readonly permission = new Table([["key"]], undefined, () => ({
    description: null,
    status: "active",
    deletedAt: null,
  }));
  readonly rolePermission = new Table([["roleId", "permissionId"]]);
  readonly resourceServer = new Table([["tenantId", "identifier"]], undefined, () => ({
    attributes: {},
    publicId: nanoid(),
    description: null,
    status: "active",
    deletedAt: null,
  }));
  readonly resourcePermission = new Table([["resourceId", "key"]], undefined, () => ({
    publicId: nanoid(),
    description: null,
    deletedAt: null,
  }));
  readonly roleResourcePermission = new Table([["roleId", "resourcePermissionId"]]);
  readonly clientResourcePermission = new Table([["clientId", "resourcePermissionId"]]);
  readonly legalDocument = new Table([["tenantId", "type", "version"]], undefined, () => ({
    publicId: nanoid(),
    required: true,
    deletedAt: null,
  }));
  readonly legalAcceptance = new Table([["userId", "documentId"]]);
  readonly appAttestKey = new Table([["clientId", "keyId"]], undefined, () => ({
    counter: 0n,
    lastUsedAt: fakeNow(),
  }));
  readonly userRole = new Table([["userId", "roleId"]], undefined, () => ({
    expiresAt: null,
    assignedBy: null,
  }));
  readonly userPermission = new Table([["userId", "permissionId"]], undefined, () => ({
    expiresAt: null,
    conditions: null,
    assignedBy: null,
  }));
  readonly tenantMembership = new Table([["tenantId", "userId"]], undefined, () => ({
    attributes: {},
  }));
  readonly attributeDefinition = new Table([["tenantId", "entity", "key"]], undefined, () => ({
    publicId: nanoid(),
    required: false,
    defaultValue: null,
    maxLength: null,
    minValue: null,
    maxValue: null,
    pattern: null,
    options: [],
    editableBy: "admin",
    pii: false,
    claim: null,
    position: 100,
    deletedAt: null,
  }));
  readonly makerCheckerRequest = new Table([], undefined, () => ({
    publicId: nanoid(),
    status: "pending",
    decidedBy: null,
    decidedAt: null,
    reason: null,
  }));
  readonly mfaFactor = new Table([["credentialId"]], undefined, () => ({
    publicId: nanoid(),
    enabled: false,
    verifiedAt: null,
    lastUsedStep: null,
    transports: [],
    label: null,
    secretCiphertext: null,
    destinationMasked: null,
  }));
  readonly otpChallenge = new Table([], undefined, () => ({
    attempts: 0,
    maxAttempts: 5,
    consumedAt: null,
    factorId: null,
  }));
  readonly recoveryCode = new Table([], undefined, () => ({ usedAt: null }));
  readonly notificationLog = new Table([], undefined, () => ({
    errorCode: null,
    traceId: null,
    locale: null,
  }));
  readonly captchaSite = new Table(
    [["siteKey"], ["previousSiteKey"], ["tenantId", "name"]],
    undefined,
    () => ({
      publicId: nanoid(),
      status: "active",
      previousSiteKey: null,
      siteKeyGraceUntil: null,
      previousSecretHash: null,
      graceUntil: null,
      gatewaySecret: null,
      config: {},
      deletedAt: null,
      audVersion: 1,
      changedReason: null,
    }),
    (row) => {
      row.audVersion = Number(row.audVersion ?? 1) + 1;
      row.changedReason = currentAuditContext()?.reason ?? null;
    },
  );
  /** `cid` es la clave primaria: la unicidad hace el canje atómico, como en PostgreSQL. */
  readonly captchaRedemption = new Table([["cid"]]);
  readonly captchaFailure = new Table();
  readonly captchaMetricHourly = new Table(
    [["siteId", "bucket", "browser", "os", "action", "hostname", "provider", "level"]],
    undefined,
    () => ({
      issued: 0,
      solved: 0,
      failed: 0,
      redeemed: 0,
      escalated: 0,
      verified: 0,
      invalid: 0,
      duplicate: 0,
      expired: 0,
      bypass: 0,
    }),
  );
  readonly captchaEvent = new Table([], undefined, () => ({ cid: null, provider: null }));
  readonly platformSetting = new Table([["key"]]);
  readonly notificationProvider = new Table([["name"]], undefined, () => ({
    publicId: nanoid(),
    priority: 100,
    status: "active",
    settings: {},
    secretBlock: null,
    deletedAt: null,
  }));
  readonly signingKey = new Table([["kid"]]);
  readonly masterKeyVersion = new Table([["version"]]);
  readonly auditEvent = new Table([["scope", "seq"]]);
  readonly dataAuditLog = new Table([["seq"]]);
  /** Simula una base caída: `$queryRaw` falla. */
  databaseDown = false;
  private lockHeld = false;
  /** Cuántas veces se intentó tomar el advisory lock y cuántas se obtuvo. */
  readonly lockAttempts = { tried: 0, acquired: 0 };

  $connect(): Promise<void> {
    return Promise.resolve();
  }

  $disconnect(): Promise<void> {
    return Promise.resolve();
  }

  $queryRaw(query: unknown): Promise<unknown[]> {
    if (this.databaseDown) return Promise.reject(new Error("connection refused"));
    const text =
      typeof query === "object" && query !== null && "sql" in query ? String(query.sql) : "";
    if (text.includes("pg_try_advisory_xact_lock")) {
      this.lockAttempts.tried += 1;
      if (this.lockHeld) return Promise.resolve([{ locked: false }]);
      this.lockHeld = true;
      this.lockAttempts.acquired += 1;
      return Promise.resolve([{ locked: true }]);
    }
    return Promise.resolve([{ "?column?": 1 }]);
  }

  /** El lock `xact` se libera al terminar la transacción, igual que en PostgreSQL. */
  async $transaction<T>(fn: (tx: this) => Promise<T>): Promise<T> {
    const heldBefore = this.lockHeld;
    try {
      return await fn(this);
    } finally {
      if (!heldBefore) this.lockHeld = false;
    }
  }

  asPrisma(): PrismaService {
    return this as unknown as PrismaService;
  }
}
