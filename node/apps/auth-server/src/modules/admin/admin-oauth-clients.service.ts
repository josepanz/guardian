// Administración de clientes OAuth registrados (`Client`) de un tenant. Patrón: servicio de
// aplicación con validación en el borde (`oauth-client-rules.ts`) y borrado lógico con restore.
//  - Secretos: un cliente confidencial con `client_secret_*` recibe un `gcs1_` de 32 bytes de CSPRNG;
//    se guarda SOLO `HMAC(SK("apikey-lookup"), secret)` y el valor viaja UNA vez (alta o rotación).
//    Ninguna lectura posterior, ni el log, ni la auditoría de datos lo contienen.
//  - Rotación con gracia: la generación anterior vale hasta `graceUntil` (0 a 30 días, 0 = revocada);
//    atómica con la unicidad `(client_id, generation)`: quien pierde la carrera recibe 409.
//  - JWKS (`private_key_jwt`): solo claves públicas ES256/EdDSA validadas por el core; se rotan
//    agregando la nueva y retirando la vieja (con gracia opcional vía `expiresAt`).
//  - Los clientes que pertenecen a un API Client (`gak1_api_key` o ligados por `oauthClientId`) se
//    administran en `api-clients`: acá no existen (404, igual que lo ajeno: anti-BOLA).
//  - `type` y `tokenEndpointAuthMethod` no cambian después del alta (se crea otro cliente).
import { ConflictException, Inject, Injectable } from "@nestjs/common";
import { Prisma, type Client, type ClientJwk, type ClientSecret } from "@prisma/client";
import {
  b62Encode,
  b64uDecode,
  clientSecretHash,
  generateClientSecret,
  GuardianError,
  randomToken,
} from "@josepanz/guardian-core";
import type { AdminPrincipal } from "../../common/auth/principal";
import { PolicyViolationException } from "../../common/http/problem.exceptions";
import { APP_CONFIG, type AppConfig } from "../../core/config";
import { ClockService } from "../../core/crypto/clock.service";
import { KeyRingService } from "../../core/crypto/key-ring.service";
import { PrismaService } from "../../core/prisma/prisma.service";
import { MAX_GRACE_SECONDS } from "../api-clients/client-secret.service";
import { parsePublicJwk, sanitizePublicJwk } from "../api-clients/signed-keys";
import { AuditService } from "../audit/audit.service";
import type { AttributeMap } from "../attributes/attribute-rules";
import { AttributesService, toJson } from "../attributes/attributes.service";
import {
  auditAdmin,
  decodeCursor,
  type ListOptions,
  notFound,
  type Page,
  pageLimit,
  toPage,
} from "./admin-support";
import { SigningKeysService } from "../signing-keys/signing-keys.service";
import {
  FACTOR_KINDS,
  parseClientMfa,
  parseTenantPolicy,
  validateClientMfa,
} from "../mfa/mfa-policy";
import {
  parseAttestation,
  validateAttestation,
  type ClientAttestation,
} from "../attestation/attestation-config";
import {
  type ApplicationType,
  type ClientDraft,
  clientProblems,
  SECRET_AUTH_METHODS,
} from "./oauth-client-rules";

/** Permisos de recursos asignados a un cliente M2M, agrupados por recurso (20f; solo lectura). */
export interface ClientResourcePermissionsView {
  readonly resourceId: string;
  readonly identifier: string;
  readonly name: string;
  readonly permissions: readonly string[];
}

export interface OAuthClientView {
  readonly id: string;
  readonly clientId: string;
  readonly name: string;
  readonly type: "public" | "confidential";
  /** `web` o `native` (RFC 8252). */
  readonly applicationType: ApplicationType;
  /** Solo nativos: cliente propio de confianza (puede omitir el consentimiento con esquema propio). */
  readonly trustedFirstParty: boolean;
  /** `active` | `suspended` | `revoked` | `deleted` (borrado lógico). */
  readonly status: string;
  readonly deletedAt: string | null;
  readonly redirectUris: readonly string[];
  readonly postLogoutRedirectUris: readonly string[];
  readonly allowedOrigins: readonly string[];
  readonly grantTypes: readonly string[];
  readonly scopes: readonly string[];
  readonly audiences: readonly string[];
  readonly tokenEndpointAuthMethod: string;
  readonly tokenMode: string;
  readonly requireConsent: boolean;
  readonly dpopRequired: boolean;
  readonly cookieSession: boolean;
  /** Perfil de firma de tokens propio (`null` = hereda el del tenant). */
  readonly tokenProfile: "classic" | "hybrid" | "pq" | null;
  readonly accessTokenTtlSeconds: number;
  readonly refreshAbsoluteTtlSeconds: number;
  readonly refreshIdleTtlSeconds: number;
  /** Política MFA propia del cliente (`null` = no aporta: rigen tenant y roles). */
  readonly mfa: { readonly mode?: string; readonly allowedFactors?: readonly string[] } | null;
  /** Atestación de app del login nativo (`null` = apagada). Ver `attestation-config.ts`. */
  readonly attestation: ClientAttestation | null;
  /** Generaciones de secreto (solo la pista de 4 caracteres, nunca el valor). */
  readonly secrets: readonly SecretView[];
  readonly jwks: readonly JwkView[];
  readonly createdAt: string;
  /** Atributos extensibles declarados para la entidad `client` (oleada 22). */
  readonly attributes: AttributeMap;
}

export interface SecretView {
  readonly generation: number;
  readonly hint: string;
  readonly status: string;
  readonly graceUntil: string | null;
}

export interface JwkView {
  readonly kid: string;
  readonly alg: string;
  readonly status: string;
  readonly expiresAt: string | null;
}

export interface CreateOAuthClientInput {
  readonly name: string;
  readonly type: "public" | "confidential";
  /** `web` (por defecto) o `native`: nativo = público + PKCE, esquema propio y loopback (RFC 8252). */
  readonly applicationType?: ApplicationType | undefined;
  /** Solo nativos; auditado. Permite no pedir consentimiento con esquema propio. */
  readonly trustedFirstParty?: boolean | undefined;
  readonly tokenEndpointAuthMethod?: string | undefined;
  readonly redirectUris?: readonly string[] | undefined;
  readonly postLogoutRedirectUris?: readonly string[] | undefined;
  readonly allowedOrigins?: readonly string[] | undefined;
  readonly grantTypes: readonly string[];
  readonly scopes?: readonly string[] | undefined;
  readonly audiences?: readonly string[] | undefined;
  readonly tokenMode?: "embedded" | "reference" | undefined;
  readonly requireConsent?: boolean | undefined;
  readonly dpopRequired?: boolean | undefined;
  readonly cookieSession?: boolean | undefined;
  readonly tokenProfile?: "classic" | "hybrid" | "pq" | null | undefined;
  readonly accessTokenTtlSeconds?: number | undefined;
  readonly refreshAbsoluteTtlSeconds?: number | undefined;
  readonly refreshIdleTtlSeconds?: number | undefined;
  /** Política MFA del cliente: `{ mode: optional|required, allowedFactors? }`; `null` la quita. */
  readonly mfa?: Record<string, unknown> | null | undefined;
  /** Atestación de app (solo nativos): `{ mode, android?, ios? }`; `null` la quita. */
  readonly attestation?: Record<string, unknown> | null | undefined;
  /** `private_key_jwt`: clave pública inicial (opcional; sin ella el cliente no puede autenticarse). */
  readonly publicJwk?: unknown;
  /** Atributos extensibles (oleada 22): validados contra la definición del tenant. */
  readonly attributes?: Record<string, unknown> | undefined;
}

export type UpdateOAuthClientInput = Partial<
  Omit<CreateOAuthClientInput, "type" | "applicationType" | "tokenEndpointAuthMethod" | "publicJwk">
>;

export interface IssuedClientSecret {
  /** Valor en claro: se muestra UNA vez. */
  readonly secret: string;
  readonly generation: number;
}

const DEFAULTS = {
  accessTokenTtlSeconds: 600,
  refreshAbsoluteTtlSeconds: 2_592_000,
  refreshIdleTtlSeconds: 604_800,
} as const;

const isUniqueViolation = (e: unknown): boolean =>
  typeof e === "object" && e !== null && "code" in e && e.code === "P2002";

const view = (
  c: Client,
  secrets: readonly ClientSecret[],
  jwks: readonly ClientJwk[],
  attributes: AttributeMap,
): OAuthClientView => ({
  id: c.publicId,
  clientId: c.clientId,
  name: c.name,
  type: c.type,
  applicationType: c.applicationType,
  trustedFirstParty: c.trustedFirstParty,
  status: c.deletedAt === null ? c.status : "deleted",
  deletedAt: c.deletedAt?.toISOString() ?? null,
  redirectUris: c.redirectUris,
  postLogoutRedirectUris: c.postLogoutRedirectUris,
  allowedOrigins: c.allowedOrigins,
  grantTypes: c.grantTypes,
  scopes: c.scopes,
  audiences: c.audiences,
  tokenEndpointAuthMethod: c.tokenEndpointAuthMethod,
  tokenMode: c.tokenMode,
  requireConsent: c.requireConsent,
  dpopRequired: c.dpopRequired,
  cookieSession: c.cookieSession,
  tokenProfile: c.tokenProfile,
  accessTokenTtlSeconds: c.accessTokenTtlSeconds,
  refreshAbsoluteTtlSeconds: c.refreshAbsoluteTtlSeconds,
  refreshIdleTtlSeconds: c.refreshIdleTtlSeconds,
  mfa: parseClientMfa(c.mfa) ?? null,
  attestation: parseAttestation(c.attestation) ?? null,
  attributes,
  secrets: secrets
    .map((s) => ({
      generation: s.generation,
      hint: s.hint,
      status: s.status,
      graceUntil: s.graceUntil?.toISOString() ?? null,
    }))
    .sort((a, b) => b.generation - a.generation),
  jwks: jwks.map((k) => ({
    kid: k.kid,
    alg: k.alg,
    status: k.status,
    expiresAt: k.expiresAt?.toISOString() ?? null,
  })),
  createdAt: c.createdAt.toISOString(),
});

@Injectable()
export class AdminOAuthClientsService {
  constructor(
    @Inject(APP_CONFIG) private readonly config: AppConfig,
    private readonly prisma: PrismaService,
    private readonly clock: ClockService,
    private readonly keys: KeyRingService,
    private readonly audit: AuditService,
    private readonly signing: SigningKeysService,
    private readonly attributes: AttributesService,
  ) {}

  private async render(c: Client): Promise<OAuthClientView> {
    const [secrets, jwks] = await Promise.all([
      this.prisma.clientSecret.findMany({ where: { clientId: c.id } }),
      this.prisma.clientJwk.findMany({ where: { clientId: c.id } }),
    ]);
    const attrs = await this.attributes.forEntity(c.tenantId, "client");
    return view(c, secrets, jwks, attrs.view(c.attributes));
  }

  /** Ids de los clientes OAuth que administra un API Client: no se ven ni se tocan desde acá. */
  private async managedIds(tenantId: string): Promise<string[]> {
    const rows = await this.prisma.apiClient.findMany({
      where: { tenantId, oauthClientId: { not: null } },
    });
    return rows.flatMap((r) => (r.oauthClientId === null ? [] : [r.oauthClientId]));
  }

  private async find(tenantId: string, publicId: string, deleted = false): Promise<Client> {
    const row = await this.prisma.client.findFirst({
      where: { publicId: publicId.slice(0, 64), tenantId, ...(deleted ? {} : { deletedAt: null }) },
    });
    if (row === null) return notFound();
    const managed = await this.prisma.apiClient.findFirst({
      where: { oauthClientId: row.id, tenantId },
    });
    if (managed !== null || row.tokenEndpointAuthMethod === "gak1_api_key") return notFound();
    return row;
  }

  private draft(
    base: Pick<Client, "type" | "tokenEndpointAuthMethod"> & {
      readonly applicationType?: ApplicationType;
    },
    i: Partial<CreateOAuthClientInput>,
    c?: Client,
  ): ClientDraft {
    const applicationType = base.applicationType ?? "web";
    return {
      type: base.type,
      applicationType,
      // Nativo: el consentimiento explícito es el valor por defecto (RFC 8252 §8.6).
      requireConsent: i.requireConsent ?? c?.requireConsent ?? applicationType === "native",
      trustedFirstParty: i.trustedFirstParty ?? c?.trustedFirstParty ?? false,
      tokenEndpointAuthMethod: base.tokenEndpointAuthMethod,
      redirectUris: i.redirectUris ?? c?.redirectUris ?? [],
      postLogoutRedirectUris: i.postLogoutRedirectUris ?? c?.postLogoutRedirectUris ?? [],
      allowedOrigins: i.allowedOrigins ?? c?.allowedOrigins ?? [],
      grantTypes: i.grantTypes ?? c?.grantTypes ?? [],
      scopes: i.scopes ?? c?.scopes ?? [],
      audiences: i.audiences ?? c?.audiences ?? [],
      accessTokenTtlSeconds:
        i.accessTokenTtlSeconds ?? c?.accessTokenTtlSeconds ?? DEFAULTS.accessTokenTtlSeconds,
      refreshAbsoluteTtlSeconds:
        i.refreshAbsoluteTtlSeconds ??
        c?.refreshAbsoluteTtlSeconds ??
        DEFAULTS.refreshAbsoluteTtlSeconds,
      refreshIdleTtlSeconds:
        i.refreshIdleTtlSeconds ?? c?.refreshIdleTtlSeconds ?? DEFAULTS.refreshIdleTtlSeconds,
      cookieSession: i.cookieSession ?? c?.cookieSession ?? false,
      tokenProfile: i.tokenProfile === undefined ? (c?.tokenProfile ?? null) : i.tokenProfile,
    };
  }

  /** Un perfil `hybrid` o `pq` necesita una clave ML-DSA-65 activa: se crea al configurarlo. */
  private async ensurePqFor(
    profile: ClientDraft["tokenProfile"],
    admin: AdminPrincipal,
  ): Promise<void> {
    if (profile === "hybrid" || profile === "pq") {
      await this.signing.ensurePqKey(`user:${admin.userPublicId}`);
    }
  }

  /**
   * `mfa` del cliente: forma cerrada y, además, que los factores del cliente no queden disjuntos con
   * los del tenant (con `required` nadie podría enrolar ni entrar): 422 con razones.
   */
  private async mfaValue(
    tenantId: string,
    mfa: Record<string, unknown> | null | undefined,
  ): Promise<Prisma.InputJsonObject | typeof Prisma.DbNull | undefined> {
    if (mfa === undefined) return undefined;
    if (mfa === null) return Prisma.DbNull;
    const problems = validateClientMfa(mfa);
    if (problems.length === 0 && mfa.allowedFactors !== undefined) {
      const tenant = await this.prisma.tenant.findFirst({ where: { id: tenantId } });
      const allowed = parseTenantPolicy(tenant?.settings).allowedFactors ?? FACTOR_KINDS;
      if (
        !(mfa.allowedFactors as string[]).some((f) => (allowed as readonly string[]).includes(f))
      ) {
        problems.push("mfa.allowedFactors.disjoint");
      }
    }
    if (problems.length > 0) throw new PolicyViolationException("OAUTH_CLIENT_INVALID", problems);
    return JSON.parse(JSON.stringify(mfa)) as Prisma.InputJsonObject;
  }

  /**
   * `attestation` del cliente: forma cerrada (422 con razones) y solo en clientes nativos de confianza
   * (el login nativo es lo único que la usa). `undefined` = no cambia; `null` = la quita.
   */
  private attestationValue(
    attestation: Record<string, unknown> | null | undefined,
    app: { readonly applicationType?: string | undefined },
  ): Prisma.InputJsonObject | typeof Prisma.DbNull | undefined {
    if (attestation === undefined) return undefined;
    if (attestation === null) return Prisma.DbNull;
    const { problems: found, value } = validateAttestation(attestation);
    const problems = [...found];
    const active = attestation.mode === "shadow" || attestation.mode === "enforce";
    if (active && app.applicationType !== "native") problems.push("attestation.notNative");
    if (problems.length > 0 || value === undefined) {
      throw new PolicyViolationException("OAUTH_CLIENT_INVALID", problems);
    }
    return JSON.parse(JSON.stringify(value)) as Prisma.InputJsonObject;
  }

  private assertValid(d: ClientDraft): void {
    const problems = clientProblems(d, {
      isProduction: this.config.isProduction,
      accessTokenMaxTtlSeconds: this.config.signing.accessTokenMaxTtlSeconds,
      signingAlg: this.config.signing.alg,
    });
    if (problems.length > 0) throw new PolicyViolationException("OAUTH_CLIENT_INVALID", problems);
  }

  // ------------------------------------------------------------------ lectura

  async list(tenantId: string, opts: ListOptions): Promise<Page<OAuthClientView>> {
    const limit = pageLimit(opts.limit);
    const after = decodeCursor(opts.cursor);
    const managed = await this.managedIds(tenantId);
    const rows = await this.prisma.client.findMany({
      where: {
        tenantId,
        tokenEndpointAuthMethod: { not: "gak1_api_key" },
        ...(opts.includeDeleted === true ? {} : { deletedAt: null }),
        AND: [
          ...(after === undefined ? [] : [{ id: { gt: after } }]),
          ...(managed.length === 0 ? [] : [{ id: { not: { in: managed } } }]),
        ],
      },
      orderBy: { id: "asc" },
      take: limit + 1,
    });
    const page = toPage(rows, limit, (r) => r);
    const items = await Promise.all(page.items.map((c) => this.render(c)));
    return { items, nextCursor: page.nextCursor };
  }

  /** Reglas que dependen del entorno; no revela nada más que si es producción. */
  rules(): { production: boolean } {
    return { production: this.config.isProduction };
  }

  async get(tenantId: string, publicId: string, withDeleted = false): Promise<OAuthClientView> {
    return this.render(await this.find(tenantId, publicId, withDeleted));
  }

  /**
   * Permisos de recursos que llevan los tokens `client_credentials` de este cliente (los asigna la
   * pantalla del recurso). Solo lectura; excluye recursos y permisos con borrado lógico.
   */
  async resourcePermissions(
    tenantId: string,
    publicId: string,
  ): Promise<readonly ClientResourcePermissionsView[]> {
    const client = await this.find(tenantId, publicId);
    const links = await this.prisma.clientResourcePermission.findMany({
      where: { tenantId, clientId: client.id },
      include: { resourcePermission: { include: { resource: true } } },
    });
    const byResource = new Map<string, { view: ClientResourcePermissionsView; keys: string[] }>();
    for (const link of links) {
      const perm = link.resourcePermission;
      const resource = perm.resource;
      if (perm.deletedAt !== null || resource.deletedAt !== null) continue;
      const entry = byResource.get(resource.id) ?? {
        view: {
          resourceId: resource.publicId,
          identifier: resource.identifier,
          name: resource.name,
          permissions: [],
        },
        keys: [],
      };
      entry.keys.push(perm.key);
      byResource.set(resource.id, entry);
    }
    return [...byResource.values()]
      .map(({ view, keys }) => ({ ...view, permissions: keys.sort() }))
      .sort((a, b) => a.identifier.localeCompare(b.identifier));
  }

  // ------------------------------------------------------------------ alta

  async create(
    admin: AdminPrincipal,
    input: CreateOAuthClientInput,
  ): Promise<{ client: OAuthClientView; secret?: IssuedClientSecret }> {
    const method =
      input.tokenEndpointAuthMethod ?? (input.type === "public" ? "none" : "client_secret_basic");
    const draft = this.draft(
      {
        type: input.type,
        applicationType: input.applicationType ?? "web",
        tokenEndpointAuthMethod: method,
      },
      input,
    );
    this.assertValid(draft);
    const mfaValue = await this.mfaValue(admin.tenantId, input.mfa);
    const attestationValue = this.attestationValue(input.attestation, draft);
    const initialAttributes = (await this.attributes.forEntity(admin.tenantId, "client")).initial(
      input.attributes,
      "admin",
    );
    let jwk: { alg: "ES256" | "EdDSA"; publicJwk: Record<string, string> } | undefined;
    if (input.publicJwk !== undefined) {
      if (method !== "private_key_jwt")
        throw new PolicyViolationException("OAUTH_CLIENT_INVALID", ["publicJwk"]);
      jwk = this.checkJwk(input.publicJwk);
    }
    const clientId = `cl_${b62Encode(b64uDecode(randomToken(16)).subarray(0, 12), 17)}`;
    const issued = SECRET_AUTH_METHODS.includes(method) ? this.newSecret() : undefined;
    const row = await this.prisma.$transaction(async (tx) => {
      const created = await tx.client.create({
        data: {
          tenantId: admin.tenantId,
          clientId,
          name: input.name,
          type: input.type,
          applicationType: draft.applicationType ?? "web",
          trustedFirstParty: draft.trustedFirstParty ?? false,
          redirectUris: [...draft.redirectUris],
          postLogoutRedirectUris: [...draft.postLogoutRedirectUris],
          allowedOrigins: [...draft.allowedOrigins],
          grantTypes: [...draft.grantTypes],
          scopes: [...draft.scopes],
          audiences: [...draft.audiences],
          tokenEndpointAuthMethod: method,
          tokenMode: input.tokenMode ?? "embedded",
          requireConsent: draft.requireConsent ?? false,
          dpopRequired: input.dpopRequired ?? false,
          cookieSession: draft.cookieSession,
          tokenProfile: draft.tokenProfile ?? null,
          accessTokenTtlSeconds: draft.accessTokenTtlSeconds,
          refreshAbsoluteTtlSeconds: draft.refreshAbsoluteTtlSeconds,
          refreshIdleTtlSeconds: draft.refreshIdleTtlSeconds,
          ...(mfaValue === undefined ? {} : { mfa: mfaValue }),
          ...(attestationValue === undefined ? {} : { attestation: attestationValue }),
          attributes: toJson(initialAttributes),
        },
      });
      if (issued !== undefined) {
        await tx.clientSecret.create({
          data: {
            clientId: created.id,
            secretHash: issued.hash,
            masterKeyVersion: issued.version,
            hint: issued.secret.slice(-4),
            generation: 1,
          },
        });
      }
      if (jwk !== undefined) await this.insertJwk(tx, created.id, jwk);
      return created;
    });
    await this.ensurePqFor(draft.tokenProfile, admin);
    await auditAdmin(this.audit, admin, "oauth-clients", "create", row.publicId);
    if (attestationValue !== undefined) {
      await auditAdmin(this.audit, admin, "oauth-clients", "update-attestation", row.publicId);
    }
    if (row.trustedFirstParty) {
      await auditAdmin(
        this.audit,
        admin,
        "oauth-clients",
        "update-trusted-first-party",
        row.publicId,
      );
    }
    return {
      client: await this.render(row),
      ...(issued === undefined ? {} : { secret: { secret: issued.secret, generation: 1 } }),
    };
  }

  // ------------------------------------------------------------------ edición y estado

  async update(
    admin: AdminPrincipal,
    publicId: string,
    input: UpdateOAuthClientInput,
  ): Promise<OAuthClientView> {
    const current = await this.find(admin.tenantId, publicId);
    // Copias previas: el diff para auditar se calcula contra lo que había, no contra la fila editada.
    const previousAudiences = [...current.audiences];
    const previousTrusted = current.trustedFirstParty;
    const draft = this.draft(current, input, current);
    this.assertValid(draft);
    const mfaValue = await this.mfaValue(admin.tenantId, input.mfa);
    const attestationValue = this.attestationValue(input.attestation, current);
    const nextAttributes =
      input.attributes === undefined
        ? undefined
        : (await this.attributes.forEntity(admin.tenantId, "client")).apply(
            current.attributes,
            input.attributes,
            "admin",
            "update",
          );
    const updated = await this.prisma.client.update({
      where: { id: current.id },
      data: {
        ...(input.name === undefined ? {} : { name: input.name }),
        redirectUris: [...draft.redirectUris],
        postLogoutRedirectUris: [...draft.postLogoutRedirectUris],
        allowedOrigins: [...draft.allowedOrigins],
        grantTypes: [...draft.grantTypes],
        scopes: [...draft.scopes],
        audiences: [...draft.audiences],
        ...(input.tokenMode === undefined ? {} : { tokenMode: input.tokenMode }),
        ...(input.requireConsent === undefined ? {} : { requireConsent: input.requireConsent }),
        ...(input.trustedFirstParty === undefined
          ? {}
          : { trustedFirstParty: input.trustedFirstParty }),
        ...(input.dpopRequired === undefined ? {} : { dpopRequired: input.dpopRequired }),
        cookieSession: draft.cookieSession,
        tokenProfile: draft.tokenProfile ?? null,
        accessTokenTtlSeconds: draft.accessTokenTtlSeconds,
        refreshAbsoluteTtlSeconds: draft.refreshAbsoluteTtlSeconds,
        refreshIdleTtlSeconds: draft.refreshIdleTtlSeconds,
        ...(mfaValue === undefined ? {} : { mfa: mfaValue }),
        ...(attestationValue === undefined ? {} : { attestation: attestationValue }),
        ...(nextAttributes === undefined ? {} : { attributes: toJson(nextAttributes) }),
      },
    });
    await this.ensurePqFor(draft.tokenProfile, admin);
    await auditAdmin(this.audit, admin, "oauth-clients", "update", updated.publicId);
    if (input.mfa !== undefined) {
      await auditAdmin(this.audit, admin, "oauth-clients", "update-mfa-policy", updated.publicId);
    }
    if (input.attestation !== undefined) {
      await auditAdmin(this.audit, admin, "oauth-clients", "update-attestation", updated.publicId);
    }
    if (input.trustedFirstParty !== undefined && input.trustedFirstParty !== previousTrusted) {
      await auditAdmin(
        this.audit,
        admin,
        "oauth-clients",
        "update-trusted-first-party",
        updated.publicId,
      );
    }
    if (
      input.audiences !== undefined &&
      [...input.audiences].sort().join("\n") !== [...previousAudiences].sort().join("\n")
    ) {
      await auditAdmin(
        this.audit,
        admin,
        "oauth-clients",
        "update-resource-allowlist",
        updated.publicId,
      );
    }
    if (input.tokenProfile !== undefined) {
      await auditAdmin(
        this.audit,
        admin,
        "oauth-clients",
        "update-token-profile",
        updated.publicId,
      );
    }
    return this.render(updated);
  }

  async setStatus(
    admin: AdminPrincipal,
    publicId: string,
    status: "active" | "suspended",
  ): Promise<OAuthClientView> {
    const current = await this.find(admin.tenantId, publicId);
    const updated = await this.prisma.client.update({
      where: { id: current.id },
      data: { status },
    });
    await auditAdmin(
      this.audit,
      admin,
      "oauth-clients",
      status === "active" ? "enable" : "disable",
      updated.publicId,
    );
    return this.render(updated);
  }

  /**
   * Borrado lógico: el cliente deja de existir para el protocolo, se revocan sus secretos, sus claves
   * y sus refresh tokens. Restaurarlo lo deja `suspended` y sin credenciales: hay que emitir nuevas.
   */
  async remove(admin: AdminPrincipal, publicId: string): Promise<void> {
    const current = await this.find(admin.tenantId, publicId);
    const now = this.clock.nowDate();
    await this.prisma.$transaction(async (tx) => {
      await tx.clientSecret.updateMany({
        where: { clientId: current.id, status: "active" },
        data: { status: "revoked", graceUntil: now },
      });
      await tx.clientJwk.updateMany({
        where: { clientId: current.id, status: "active" },
        data: { status: "revoked" },
      });
      await tx.refreshToken.updateMany({
        where: { clientId: current.id, revokedAt: null },
        data: { revokedAt: now },
      });
      await tx.client.update({
        where: { id: current.id },
        data: { status: "revoked", deletedAt: now },
      });
    });
    await auditAdmin(this.audit, admin, "oauth-clients", "delete", current.publicId);
  }

  async restore(admin: AdminPrincipal, publicId: string): Promise<OAuthClientView> {
    const current = await this.find(admin.tenantId, publicId, true);
    if (current.deletedAt === null) throw new ConflictException();
    const restored = await this.prisma.client.update({
      where: { id: current.id },
      data: { status: "suspended", deletedAt: null },
    });
    await auditAdmin(this.audit, admin, "oauth-clients", "restore", restored.publicId);
    return this.render(restored);
  }

  // ------------------------------------------------------------------ secreto

  private newSecret(): { secret: string; hash: string; version: number } {
    const ring = this.keys.ring;
    const version = ring.activeVersion();
    const secret = generateClientSecret();
    return { secret, hash: clientSecretHash(ring, version, secret, "issue"), version };
  }

  /** Rota el secreto: generación nueva; la anterior vale hasta `graceSeconds` (0 = revocada ya). */
  async rotateSecret(
    admin: AdminPrincipal,
    publicId: string,
    graceSeconds: number,
  ): Promise<{ client: OAuthClientView; secret: IssuedClientSecret }> {
    const current = await this.find(admin.tenantId, publicId);
    if (!SECRET_AUTH_METHODS.includes(current.tokenEndpointAuthMethod))
      throw new ConflictException();
    if (!Number.isInteger(graceSeconds) || graceSeconds < 0 || graceSeconds > MAX_GRACE_SECONDS) {
      throw new PolicyViolationException("OAUTH_CLIENT_INVALID", ["graceSeconds"]);
    }
    const now = this.clock.nowDate();
    const issued = this.newSecret();
    try {
      const generation = await this.prisma.$transaction(async (tx) => {
        const live = await tx.clientSecret.findMany({ where: { clientId: current.id } });
        const last = live.reduce((m, s) => Math.max(m, s.generation), 0);
        const generation = last + 1;
        // Solo la generación inmediata anterior tiene gracia; las más viejas se revocan ya.
        const revokeNow = { status: "revoked" as const, graceUntil: now };
        await tx.clientSecret.updateMany({
          where: { clientId: current.id, status: "active", generation: { lt: last } },
          data: revokeNow,
        });
        await tx.clientSecret.updateMany({
          where: { clientId: current.id, status: "active", generation: last },
          data:
            graceSeconds > 0
              ? { graceUntil: new Date(now.getTime() + graceSeconds * 1000) }
              : revokeNow,
        });
        await tx.clientSecret.create({
          data: {
            clientId: current.id,
            secretHash: issued.hash,
            masterKeyVersion: issued.version,
            hint: issued.secret.slice(-4),
            generation,
          },
        });
        return generation;
      });
      await auditAdmin(this.audit, admin, "oauth-clients", "rotate-secret", current.publicId);
      return { client: await this.render(current), secret: { secret: issued.secret, generation } };
    } catch (e) {
      if (isUniqueViolation(e)) throw new ConflictException(); // otra rotación ganó la carrera
      throw e;
    }
  }

  // ------------------------------------------------------------------ JWKS

  private checkJwk(jwk: unknown): { alg: "ES256" | "EdDSA"; publicJwk: Record<string, string> } {
    try {
      const { alg } = parsePublicJwk(jwk);
      if (alg === "ML-DSA-65") throw new GuardianError("UNSUPPORTED_KEY");
      return { alg, publicJwk: sanitizePublicJwk(jwk) };
    } catch (e) {
      throw new PolicyViolationException("BAD_PUBLIC_KEY", [
        e instanceof GuardianError ? e.code : "BAD_KEY",
      ]);
    }
  }

  private async insertJwk(
    tx: Prisma.TransactionClient,
    clientRowId: string,
    jwk: { alg: "ES256" | "EdDSA"; publicJwk: Record<string, string> },
  ): Promise<string> {
    const kid = randomToken(16);
    await tx.clientJwk.create({
      data: { clientId: clientRowId, kid, alg: jwk.alg, publicJwk: { ...jwk.publicJwk } },
    });
    return kid;
  }

  async addJwk(
    admin: AdminPrincipal,
    publicId: string,
    publicJwk: unknown,
  ): Promise<{ client: OAuthClientView; kid: string }> {
    const current = await this.find(admin.tenantId, publicId);
    if (current.tokenEndpointAuthMethod !== "private_key_jwt") throw new ConflictException();
    const jwk = this.checkJwk(publicJwk);
    const active = await this.prisma.clientJwk.count({
      where: { clientId: current.id, status: "active" },
    });
    if (active >= 5) throw new PolicyViolationException("OAUTH_CLIENT_INVALID", ["jwks.max"]);
    const kid = await this.prisma.$transaction((tx) => this.insertJwk(tx, current.id, jwk));
    await auditAdmin(this.audit, admin, "oauth-clients", "add-jwk", current.publicId);
    return { client: await this.render(current), kid };
  }

  /** Retira una clave: revocada ya, o con gracia (`expiresAt` = ahora + gracia) para rotar sin corte. */
  async retireJwk(
    admin: AdminPrincipal,
    publicId: string,
    kid: string,
    graceSeconds: number,
  ): Promise<OAuthClientView> {
    const current = await this.find(admin.tenantId, publicId);
    if (!Number.isInteger(graceSeconds) || graceSeconds < 0 || graceSeconds > MAX_GRACE_SECONDS) {
      throw new PolicyViolationException("OAUTH_CLIENT_INVALID", ["graceSeconds"]);
    }
    const key = await this.prisma.clientJwk.findFirst({
      where: { clientId: current.id, kid: kid.slice(0, 64), status: "active" },
    });
    if (key === null) return notFound();
    const now = this.clock.nowDate();
    await this.prisma.clientJwk.update({
      where: { id: key.id },
      data:
        graceSeconds > 0
          ? { expiresAt: new Date(now.getTime() + graceSeconds * 1000) }
          : { status: "revoked" },
    });
    await auditAdmin(this.audit, admin, "oauth-clients", "retire-jwk", current.publicId);
    return this.render(current);
  }
}
