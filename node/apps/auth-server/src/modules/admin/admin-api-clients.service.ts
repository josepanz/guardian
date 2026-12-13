// Ciclo de vida de API Clients (crear, editar, regenerar secreto, estado con motivo, borrado lógico,
// credenciales GAK-1/GAK-1A). Patrón: servicio de aplicación — orquesta la política de perfiles, los
// servicios de credenciales del core y el feed de revocaciones; toda escritura de varias tablas va
// en una transacción y todo cambio queda en la auditoría.
//   - El alta devuelve los secretos UNA vez (`gcs1_`, API key GAK-1); después solo hint y kid.
//   - Un cliente hereda su `ClientProfile`: se valida al crear y al editar que solo endurezca.
//   - `client_credentials` crea un cliente OAuth asociado (mismo `client_id`) y replica el secreto.
//   - Revocar, suspender, borrar, regenerar o editar publica un evento en el feed: los validadores
//     remotos y la caché de verificación se enteran al instante (push) o en el siguiente polling.
//   - "No existe" y "no es tuyo" son ambos 404 (anti-BOLA): todo se busca acotado por tenant.
import { ConflictException, Inject, Injectable } from "@nestjs/common";
import type { ApiClient, ApiCredential, ClientProfile, Prisma } from "@prisma/client";
import { b62Encode, b64uDecode, randomToken } from "@josepanz/guardian-core";
import type { AdminPrincipal } from "../../common/auth/principal";
import { PolicyViolationException } from "../../common/http/problem.exceptions";
import { APP_CONFIG, type AppConfig } from "../../core/config";
import { ClockService } from "../../core/crypto/clock.service";
import { PrismaService } from "../../core/prisma/prisma.service";
import { AuditService } from "../audit/audit.service";
import {
  ApiCredentialService,
  type IssuedApiKey,
  type RegisteredPublicKey,
} from "../api-clients/api-credential.service";
import { ClientSecretService, type IssuedSecret } from "../api-clients/client-secret.service";
import {
  CredentialEventsService,
  type CredentialEventType,
} from "../api-clients/credential-events.service";
import {
  resolveSettings,
  settingsViolations,
  type ApiClientSettings,
  type SettingsInput,
} from "../api-clients/profile.policy";
import { decodeCursor, notFound, pageLimit, toPage, type Page } from "./admin-support";

type Tx = Prisma.TransactionClient;

export interface ApiClientView {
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
  readonly statusChangedBy: string | null;
  readonly statusChangedAt: string | null;
  readonly lastUsedAt: string | null;
  readonly deletedAt: string | null;
  readonly createdAt: string;
}

export interface CredentialView {
  /** `kid` (api_key y public_key) o `secret-g<n>` (secretos gcs1_). */
  readonly id: string;
  readonly type: "api_key" | "public_key" | "secret";
  readonly generation: number;
  readonly hint: string | null;
  readonly status: string;
  readonly graceUntil: string | null;
  readonly expiresAt: string | null;
  readonly createdAt: string;
}

/** Secretos recién emitidos: se devuelven una sola vez. */
export interface IssuedCredentials {
  readonly secret?: IssuedSecret;
  readonly apiKey?: IssuedApiKey;
  readonly publicKey?: Pick<RegisteredPublicKey, "kid" | "alg">;
}

export interface CreateApiClientInput extends SettingsInput {
  readonly name: string;
  readonly consumerId: string;
  readonly profileId?: string | undefined;
  readonly audiences?: readonly string[] | undefined;
  readonly publicJwk?: unknown;
}

export interface UpdateApiClientInput extends SettingsInput {
  readonly name?: string | undefined;
  readonly profileId?: string | undefined;
  readonly audiences?: readonly string[] | undefined;
  readonly publicJwk?: unknown;
}

export interface ApiClientListOptions {
  readonly limit?: number | undefined;
  readonly cursor?: string | undefined;
  readonly status?: "active" | "suspended" | "revoked" | undefined;
  readonly consumerId?: string | undefined;
  readonly includeDeleted?: boolean | undefined;
}

const iso = (d: Date | null): string | null => (d === null ? null : d.toISOString());

@Injectable()
export class AdminApiClientsService {
  constructor(
    @Inject(APP_CONFIG) private readonly config: AppConfig,
    private readonly prisma: PrismaService,
    private readonly audit: AuditService,
    private readonly clock: ClockService,
    private readonly secrets: ClientSecretService,
    private readonly credentials: ApiCredentialService,
    private readonly events: CredentialEventsService,
  ) {}

  // ------------------------------------------------------------------ lectura

  private async view(c: ApiClient): Promise<ApiClientView> {
    const consumer = await this.prisma.consumer.findFirst({ where: { id: c.consumerId } });
    const profile =
      c.profileId === null
        ? null
        : await this.prisma.clientProfile.findFirst({ where: { id: c.profileId } });
    return {
      id: c.publicId,
      clientId: c.clientId,
      name: c.name,
      consumerId: consumer?.publicId ?? "",
      profile: profile?.name ?? null,
      allowedAuthModes: c.allowedAuthModes,
      scopes: c.scopes,
      allowedIps: c.allowedIps,
      rateLimitPerMinute: c.rateLimitPerMinute,
      burst: c.burst,
      expiresAt: iso(c.expiresAt),
      status: c.status,
      statusReason: c.statusReason,
      statusChangedBy: c.statusChangedBy,
      statusChangedAt: iso(c.statusChangedAt),
      lastUsedAt: iso(c.lastUsedAt),
      deletedAt: iso(c.deletedAt),
      createdAt: c.createdAt.toISOString(),
    };
  }

  private async findOwned(
    tenantId: string,
    publicId: string,
    withDeleted = false,
  ): Promise<ApiClient> {
    const row = await this.prisma.apiClient.findFirst({
      where: {
        publicId: publicId.slice(0, 64),
        tenantId,
        ...(withDeleted ? {} : { deletedAt: null }),
      },
    });
    return row ?? notFound();
  }

  async list(tenantId: string, opts: ApiClientListOptions): Promise<Page<ApiClientView>> {
    const limit = pageLimit(opts.limit);
    const after = decodeCursor(opts.cursor);
    let consumerFilter: { consumerId: string } | Record<string, never> = {};
    if (opts.consumerId !== undefined) {
      const consumer = await this.prisma.consumer.findFirst({
        where: { publicId: opts.consumerId.slice(0, 64), tenantId, deletedAt: null },
      });
      if (consumer === null) return { items: [], nextCursor: null };
      consumerFilter = { consumerId: consumer.id };
    }
    const rows = await this.prisma.apiClient.findMany({
      where: {
        tenantId,
        ...(opts.includeDeleted === true ? {} : { deletedAt: null }),
        ...(opts.status === undefined ? {} : { status: opts.status }),
        ...consumerFilter,
        ...(after === undefined ? {} : { AND: [{ id: { gt: after } }] }),
      },
      orderBy: { id: "asc" },
      take: limit + 1,
    });
    const page = toPage(rows, limit, (r) => r);
    return {
      items: await Promise.all(page.items.map((r) => this.view(r))),
      nextCursor: page.nextCursor,
    };
  }

  async get(tenantId: string, id: string, withDeleted = false): Promise<ApiClientView> {
    return this.view(await this.findOwned(tenantId, id, withDeleted));
  }

  // ------------------------------------------------------------------ alta

  async create(
    admin: AdminPrincipal,
    input: CreateApiClientInput,
  ): Promise<{ client: ApiClientView; credentials: IssuedCredentials }> {
    const now = this.clock.nowDate();
    const consumer = await this.prisma.consumer.findFirst({
      where: { publicId: input.consumerId.slice(0, 64), tenantId: admin.tenantId, deletedAt: null },
    });
    if (consumer === null) return notFound();
    const profile = await this.findProfile(admin.tenantId, input.profileId);
    const settings = this.settingsFor(profile, input, now);
    this.assertSettings(profile, settings, now);

    const tenantPublicId = admin.tenantPublicId;
    const { apiClient, credentials } = await this.prisma.$transaction(async (tx) => {
      const created = await tx.apiClient.create({
        data: {
          tenantId: admin.tenantId,
          consumerId: consumer.id,
          profileId: profile?.id ?? null,
          clientId: `ac_${b62Encode(b64uDecode(randomToken(16)).subarray(0, 12), 17)}`,
          name: input.name,
          allowedAuthModes: [...settings.allowedAuthModes],
          scopes: [...settings.scopes],
          allowedIps: [...settings.allowedIps],
          rateLimitPerMinute: settings.rateLimitPerMinute,
          burst: settings.burst,
          expiresAt: settings.expiresAt,
        },
      });
      const issued = await this.provision(tx, created, tenantPublicId, settings, input);
      return { apiClient: issued.apiClient, credentials: issued.credentials };
    });
    await this.record(admin, "create", apiClient.publicId);
    return { client: await this.view(apiClient), credentials };
  }

  // ------------------------------------------------------------------ edición

  async update(
    admin: AdminPrincipal,
    id: string,
    input: UpdateApiClientInput,
  ): Promise<{ client: ApiClientView; credentials: IssuedCredentials }> {
    const current = await this.findOwned(admin.tenantId, id);
    const now = this.clock.nowDate();
    const profile =
      input.profileId === undefined
        ? await this.profileOf(current)
        : await this.findProfile(admin.tenantId, input.profileId);
    const oauth =
      current.oauthClientId === null
        ? null
        : await this.prisma.client.findFirst({ where: { id: current.oauthClientId } });
    const settings: ApiClientSettings = {
      allowedAuthModes: input.allowedAuthModes ?? current.allowedAuthModes,
      scopes: input.scopes ?? current.scopes,
      allowedIps: input.allowedIps ?? current.allowedIps,
      rateLimitPerMinute: input.rateLimitPerMinute ?? current.rateLimitPerMinute,
      burst: input.burst ?? current.burst,
      expiresAt: input.expiresAt === undefined ? current.expiresAt : input.expiresAt,
      tokenAuthMethod:
        input.tokenAuthMethod ?? oauth?.tokenEndpointAuthMethod ?? "client_secret_basic",
    };
    this.assertSettings(profile, settings, now, current.expiresAt);

    const { apiClient, credentials } = await this.prisma.$transaction(async (tx) => {
      const updated = await tx.apiClient.update({
        where: { id: current.id },
        data: {
          ...(input.name === undefined ? {} : { name: input.name }),
          profileId: profile?.id ?? null,
          allowedAuthModes: [...settings.allowedAuthModes],
          scopes: [...settings.scopes],
          allowedIps: [...settings.allowedIps],
          rateLimitPerMinute: settings.rateLimitPerMinute,
          burst: settings.burst,
          expiresAt: settings.expiresAt,
        },
      });
      const issued = await this.provision(tx, updated, admin.tenantPublicId, settings, input);
      await this.syncOauthClient(tx, issued.apiClient, settings, input.audiences);
      return { apiClient: issued.apiClient, credentials: issued.credentials };
    });
    await this.publish(apiClient, "client.updated", "SETTINGS_UPDATED");
    await this.record(admin, "update", apiClient.publicId);
    return { client: await this.view(apiClient), credentials };
  }

  // ------------------------------------------------------------------ estado

  /** Activar, suspender o revocar con motivo y actor. Revocar es terminal. */
  async setStatus(
    admin: AdminPrincipal,
    id: string,
    input: { status: "active" | "suspended" | "revoked"; reason?: string | undefined },
  ): Promise<ApiClientView> {
    const current = await this.findOwned(admin.tenantId, id);
    if (current.status === "revoked") throw new ConflictException();
    if (input.status !== "active" && (input.reason === undefined || input.reason.trim() === "")) {
      throw new PolicyViolationException("REASON_REQUIRED", ["REASON_REQUIRED"]);
    }
    const now = this.clock.nowDate();
    const updated = await this.prisma.$transaction(async (tx) => {
      const row = await tx.apiClient.update({
        where: { id: current.id },
        data: {
          status: input.status,
          statusReason: input.reason ?? null,
          statusChangedBy: `user:${admin.userPublicId}`,
          statusChangedAt: now,
        },
      });
      if (current.oauthClientId !== null) {
        await tx.client.updateMany({
          where: { id: current.oauthClientId },
          data: { status: input.status },
        });
      }
      return row;
    });
    const type: CredentialEventType =
      input.status === "revoked"
        ? "client.revoked"
        : input.status === "suspended"
          ? "client.suspended"
          : "client.updated";
    await this.publish(updated, type, input.reason ?? "REACTIVATED");
    await this.record(admin, `status.${input.status}`, updated.publicId);
    return this.view(updated);
  }

  async remove(admin: AdminPrincipal, id: string): Promise<void> {
    const current = await this.findOwned(admin.tenantId, id);
    const now = this.clock.nowDate();
    await this.prisma.$transaction(async (tx) => {
      await tx.apiClient.update({
        where: { id: current.id },
        data: {
          deletedAt: now,
          status: "revoked",
          statusReason: "DELETED",
          statusChangedBy: `user:${admin.userPublicId}`,
          statusChangedAt: now,
        },
      });
      await tx.apiCredential.updateMany({
        where: { apiClientId: current.id, status: "active" },
        data: { status: "revoked" },
      });
      if (current.oauthClientId !== null) {
        await tx.client.updateMany({
          where: { id: current.oauthClientId },
          data: { status: "revoked", deletedAt: now },
        });
      }
    });
    await this.publish(current, "client.deleted", "DELETED");
    await this.record(admin, "delete", current.publicId);
  }

  /**
   * Restaura un cliente borrado. Vuelve `suspended` (fallo cerrado: sus credenciales siguen
   * revocadas; se reactiva y se le emiten credenciales nuevas a propósito). 409 si no estaba borrado.
   */
  async restore(admin: AdminPrincipal, id: string): Promise<ApiClientView> {
    const current = await this.findOwned(admin.tenantId, id, true);
    if (current.deletedAt === null) throw new ConflictException();
    const now = this.clock.nowDate();
    const restored = await this.prisma.$transaction(async (tx) => {
      const row = await tx.apiClient.update({
        where: { id: current.id },
        data: {
          deletedAt: null,
          status: "suspended",
          statusReason: "RESTORED",
          statusChangedBy: `user:${admin.userPublicId}`,
          statusChangedAt: now,
        },
      });
      if (current.oauthClientId !== null) {
        await tx.client.updateMany({
          where: { id: current.oauthClientId },
          data: { status: "suspended", deletedAt: null },
        });
      }
      return row;
    });
    await this.record(admin, "restore", restored.publicId);
    return this.view(restored);
  }

  // ------------------------------------------------------------------ secreto

  /** Regenera el secreto `gcs1_`; el anterior vale hasta `graceUntil` (0 por defecto = revocado ya). */
  async regenerateSecret(
    admin: AdminPrincipal,
    id: string,
    graceSeconds: number,
  ): Promise<{ secret: string; generation: number; hint: string; graceUntil: string | null }> {
    const current = await this.findOwned(admin.tenantId, id);
    if (
      current.status === "revoked" ||
      !(
        current.allowedAuthModes.includes("basic") ||
        current.allowedAuthModes.includes("client_credentials")
      )
    ) {
      throw new ConflictException();
    }
    const issued = await this.prisma.$transaction((tx) =>
      this.secrets.issue(tx, current, graceSeconds),
    );
    await this.publish(current, "secret.rotated", graceSeconds > 0 ? "WITH_GRACE" : "NO_GRACE");
    await this.record(admin, "secret.regenerate", current.publicId);
    const graceUntil =
      graceSeconds > 0 ? new Date(this.clock.nowDate().getTime() + graceSeconds * 1000) : null;
    return { ...issued, graceUntil: iso(graceUntil) };
  }

  // ------------------------------------------------------------------ credenciales

  async listCredentials(tenantId: string, id: string): Promise<CredentialView[]> {
    const client = await this.findOwned(tenantId, id);
    const rows = await this.prisma.apiCredential.findMany({
      where: { apiClientId: client.id },
      orderBy: { id: "asc" },
    });
    return rows.map(credentialView);
  }

  async addCredential(
    admin: AdminPrincipal,
    id: string,
    input: { type: "api_key" | "public_key"; publicJwk?: unknown },
  ): Promise<IssuedCredentials> {
    const client = await this.findOwned(admin.tenantId, id);
    if (client.status === "revoked") throw new ConflictException();
    const out = await this.prisma.$transaction(async (tx): Promise<IssuedCredentials> => {
      if (input.type === "api_key") {
        return { apiKey: await this.credentials.issueDerived(tx, client, admin.tenantPublicId) };
      }
      const key = await this.registerPublicKey(tx, client, input.publicJwk);
      return { publicKey: { kid: key.kid, alg: key.alg } };
    });
    await this.publish(client, "credential.rotated", "CREDENTIAL_ADDED");
    await this.record(admin, "credential.add", client.publicId);
    return out;
  }

  async rotateCredential(
    admin: AdminPrincipal,
    id: string,
    kid: string,
    input: { graceSeconds?: number | undefined; publicJwk?: unknown },
  ): Promise<IssuedCredentials & { generation?: number }> {
    const client = await this.findOwned(admin.tenantId, id);
    const credential = await this.findCredential(client, kid);
    const grace = input.graceSeconds ?? 0;
    const out = await this.prisma.$transaction(async (tx) => {
      if (credential.kind === "api_key_derived") {
        const apiKey = await this.credentials.rotateDerived(
          tx,
          credential,
          client,
          admin.tenantPublicId,
          grace,
        );
        return { apiKey, generation: apiKey.generation };
      }
      if (credential.kind === "public_key" && input.publicJwk !== undefined) {
        const key = await this.credentials.rotatePublicKey(
          tx,
          credential,
          client,
          input.publicJwk,
          grace,
        );
        await this.mirrorJwk(tx, client, key);
        if (grace === 0) await this.revokeJwk(tx, client, credential.kid);
        return { publicKey: { kid: key.kid, alg: key.alg } };
      }
      throw new PolicyViolationException("ROTATION_UNSUPPORTED", ["ROTATION_UNSUPPORTED"]);
    });
    await this.publish(client, "credential.rotated", grace > 0 ? "WITH_GRACE" : "NO_GRACE", kid);
    await this.record(admin, "credential.rotate", client.publicId);
    return out;
  }

  async revokeCredential(
    admin: AdminPrincipal,
    id: string,
    kid: string,
    reason: string | undefined,
  ): Promise<void> {
    const client = await this.findOwned(admin.tenantId, id);
    const credential = await this.findCredential(client, kid);
    await this.prisma.$transaction(async (tx) => {
      await tx.apiCredential.updateMany({
        where: { id: credential.id },
        data: { status: "revoked", graceUntil: this.clock.nowDate() },
      });
      await this.revokeJwk(tx, client, credential.kid);
    });
    await this.publish(client, "credential.revoked", reason ?? "REVOKED", kid);
    await this.record(admin, "credential.revoke", client.publicId);
  }

  // ------------------------------------------------------------------ helpers

  private async findCredential(client: ApiClient, kid: string): Promise<ApiCredential> {
    const row = await this.prisma.apiCredential.findFirst({
      where: { apiClientId: client.id, kid: kid.slice(0, 64) },
    });
    return row ?? notFound();
  }

  private async findProfile(
    tenantId: string,
    id: string | undefined,
  ): Promise<ClientProfile | null> {
    if (id === undefined) return null;
    const row = await this.prisma.clientProfile.findFirst({
      where: { publicId: id.slice(0, 64), tenantId },
    });
    return row ?? notFound();
  }

  private profileOf(c: ApiClient): Promise<ClientProfile | null> {
    return c.profileId === null
      ? Promise.resolve(null)
      : this.prisma.clientProfile.findFirst({ where: { id: c.profileId } });
  }

  private settingsFor(
    profile: ClientProfile | null,
    input: CreateApiClientInput,
    now: Date,
  ): ApiClientSettings {
    const base = resolveSettings(profile, input, now);
    const needsToken = base.allowedAuthModes.includes("client_credentials");
    return {
      ...base,
      tokenAuthMethod: input.tokenAuthMethod ?? (needsToken ? "client_secret_basic" : undefined),
    };
  }

  private assertSettings(
    profile: ClientProfile | null,
    settings: ApiClientSettings,
    now: Date,
    unchangedExpiry?: Date | null,
  ): void {
    // Un vencimiento que no se está cambiando no se vuelve a juzgar contra "en el pasado".
    const effective =
      unchangedExpiry !== undefined &&
      settings.expiresAt !== null &&
      unchangedExpiry !== null &&
      settings.expiresAt.getTime() === unchangedExpiry.getTime()
        ? { ...settings, expiresAt: new Date(now.getTime() + 1) }
        : settings;
    const problems = settingsViolations(profile, effective, now);
    if (problems.length > 0)
      throw new PolicyViolationException("CLIENT_SETTINGS_INVALID", problems);
  }

  /**
   * Deja las credenciales que exigen los modos habilitados: cliente OAuth (client_credentials),
   * secreto `gcs1_` (basic o client_credentials con secreto), API key GAK-1 (api_key o signed sin
   * clave pública) y la clave pública indicada. Solo emite lo que todavía no existe.
   */
  private async provision(
    tx: Tx,
    created: ApiClient,
    tenantPublicId: string,
    settings: ApiClientSettings,
    input: { audiences?: readonly string[] | undefined; publicJwk?: unknown },
  ): Promise<{ apiClient: ApiClient; credentials: IssuedCredentials }> {
    const modes = settings.allowedAuthModes;
    let apiClient = created;
    const out: {
      secret?: IssuedSecret;
      apiKey?: IssuedApiKey;
      publicKey?: Pick<RegisteredPublicKey, "kid" | "alg">;
    } = {};
    if (modes.includes("client_credentials") && apiClient.oauthClientId === null) {
      apiClient = await this.createOauthClient(tx, apiClient, settings, input.audiences);
    }
    const usesSecret =
      modes.includes("basic") ||
      (modes.includes("client_credentials") && settings.tokenAuthMethod !== "private_key_jwt");
    if (usesSecret && apiClient.secretGeneration === 0) {
      out.secret = await this.secrets.issue(tx, apiClient, 0);
    }
    const hasKey = input.publicJwk !== undefined;
    const existingDerived = await tx.apiCredential.count({
      where: { apiClientId: apiClient.id, kind: "api_key_derived", status: "active" },
    });
    const existingPublic = await tx.apiCredential.count({
      where: { apiClientId: apiClient.id, kind: "public_key", status: "active" },
    });
    const needsDerived =
      (modes.includes("api_key") ||
        (modes.includes("signed") && !hasKey && existingPublic === 0)) &&
      existingDerived === 0;
    if (needsDerived)
      out.apiKey = await this.credentials.issueDerived(tx, apiClient, tenantPublicId);
    if (hasKey) {
      const key = await this.registerPublicKey(tx, apiClient, input.publicJwk);
      out.publicKey = { kid: key.kid, alg: key.alg };
    }
    return { apiClient, credentials: out };
  }

  /** Alta de clave pública GAK-1A y, con cliente OAuth, espejo como `ClientJwk` (private_key_jwt). */
  private async registerPublicKey(
    tx: Tx,
    client: ApiClient,
    jwk: unknown,
  ): Promise<RegisteredPublicKey> {
    const key = await this.credentials.registerPublicKey(tx, client, jwk);
    await this.mirrorJwk(tx, client, key);
    return key;
  }

  private async mirrorJwk(tx: Tx, client: ApiClient, key: RegisteredPublicKey): Promise<void> {
    if (client.oauthClientId === null || key.alg === "ML-DSA-65") return;
    await tx.clientJwk.create({
      data: {
        clientId: client.oauthClientId,
        kid: key.kid,
        alg: key.alg,
        publicJwk: key.publicJwk,
      },
    });
  }

  private async revokeJwk(tx: Tx, client: ApiClient, kid: string | null): Promise<void> {
    if (client.oauthClientId === null || kid === null) return;
    await tx.clientJwk.updateMany({
      where: { clientId: client.oauthClientId, kid },
      data: { status: "revoked" },
    });
  }

  /** Cliente OAuth del modo `client_credentials`: mismo `client_id`, y copia de los secretos vivos. */
  private async createOauthClient(
    tx: Tx,
    apiClient: ApiClient,
    settings: ApiClientSettings,
    audiences: readonly string[] | undefined,
  ): Promise<ApiClient> {
    const oauth = await tx.client.create({
      data: {
        tenantId: apiClient.tenantId,
        clientId: apiClient.clientId,
        name: apiClient.name,
        type: "confidential",
        grantTypes: ["client_credentials"],
        scopes: [...settings.scopes],
        audiences: [...(audiences ?? [this.config.clientApi.audience])],
        tokenEndpointAuthMethod: settings.tokenAuthMethod ?? "client_secret_basic",
        status: apiClient.status,
      },
    });
    // Un secreto emitido antes (modo basic) sirve también en el token endpoint.
    const live = await tx.apiCredential.findMany({
      where: { apiClientId: apiClient.id, kind: "secret", status: "active" },
    });
    for (const row of live) {
      if (row.lookupHash === null || row.masterKeyVersion === null) continue;
      await tx.clientSecret.create({
        data: {
          clientId: oauth.id,
          secretHash: row.lookupHash,
          masterKeyVersion: row.masterKeyVersion,
          hint: row.hint ?? "",
          generation: row.generation,
          graceUntil: row.graceUntil,
        },
      });
    }
    return tx.apiClient.update({ where: { id: apiClient.id }, data: { oauthClientId: oauth.id } });
  }

  private async syncOauthClient(
    tx: Tx,
    apiClient: ApiClient,
    settings: ApiClientSettings,
    audiences: readonly string[] | undefined,
  ): Promise<void> {
    if (apiClient.oauthClientId === null) return;
    await tx.client.updateMany({
      where: { id: apiClient.oauthClientId },
      data: {
        name: apiClient.name,
        scopes: [...settings.scopes],
        ...(audiences === undefined ? {} : { audiences: [...audiences] }),
        ...(settings.tokenAuthMethod === undefined
          ? {}
          : { tokenEndpointAuthMethod: settings.tokenAuthMethod }),
      },
    });
  }

  private publish(
    client: ApiClient,
    type: CredentialEventType,
    reason: string,
    kid?: string,
  ): Promise<unknown> {
    return this.events.publish({
      tenantId: client.tenantId,
      type,
      clientId: client.clientId,
      kid,
      reason,
    });
  }

  private record(admin: AdminPrincipal, action: string, publicId: string): Promise<void> {
    return this.audit.recordSafe({
      scope: `tenant:${admin.tenantPublicId}`,
      tenantId: admin.tenantId,
      actor: `user:${admin.userPublicId}`,
      action: `admin.api-clients.${action}`,
      resource: `api-client:${publicId}`,
      outcome: "success",
    });
  }
}

function credentialView(c: ApiCredential): CredentialView {
  return {
    id: c.kid ?? `secret-g${String(c.generation)}`,
    type:
      c.kind === "api_key_derived" ? "api_key" : c.kind === "public_key" ? "public_key" : "secret",
    generation: c.generation,
    hint: c.hint,
    status: c.status,
    graceUntil: iso(c.graceUntil),
    expiresAt: iso(c.expiresAt),
    createdAt: c.createdAt.toISOString(),
  };
}
