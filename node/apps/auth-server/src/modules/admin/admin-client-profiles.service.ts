// ClientProfile: política con nombre y por tenant que los API Clients heredan (pueden endurecerla,
// nunca relajarla). Patrón: servicio de aplicación sobre Prisma. Editar un perfil que ya tienen
// clientes asociados NO puede dejar a ninguno fuera de política: se revalida cada cliente contra el
// perfil nuevo y, si alguno lo violaría, se rechaza con 422 (los clientes ya creados nunca quedan
// por encima del techo del perfil). Un perfil con clientes vivos no se borra.
import { ConflictException, Injectable } from "@nestjs/common";
import type { ClientProfile } from "@prisma/client";
import type { AdminPrincipal } from "../../common/auth/principal";
import type { ClientAuthMode } from "../../common/auth/client-principal";
import { PolicyViolationException } from "../../common/http/problem.exceptions";
import { ClockService } from "../../core/crypto/clock.service";
import { PrismaService } from "../../core/prisma/prisma.service";
import { AuditService } from "../audit/audit.service";
import { settingsViolations } from "../api-clients/profile.policy";
import {
  decodeCursor,
  enabledPatch,
  isUniqueViolation,
  type ListOptions,
  notFound,
  pageLimit,
  toggleStatus,
  toPage,
  type Page,
} from "./admin-support";

export interface ProfileView {
  readonly id: string;
  readonly name: string;
  readonly description: string | null;
  readonly allowedAuthModes: readonly string[];
  readonly allowedTokenAuthMethods: readonly string[];
  readonly defaultScopes: readonly string[];
  readonly requireIp: boolean;
  readonly rateLimitPerMinute: number | null;
  readonly burst: number | null;
  readonly requireExpiry: boolean;
  readonly maxExpiryDays: number | null;
  readonly enabled: boolean;
  readonly status: string;
  readonly deletedAt: string | null;
  readonly createdAt: string;
}

const view = (p: ClientProfile): ProfileView => ({
  id: p.publicId,
  name: p.name,
  description: p.description,
  allowedAuthModes: p.allowedAuthModes,
  allowedTokenAuthMethods: p.allowedTokenAuthMethods,
  defaultScopes: p.defaultScopes,
  requireIp: p.requireIp,
  rateLimitPerMinute: p.rateLimitPerMinute,
  burst: p.burst,
  requireExpiry: p.requireExpiry,
  maxExpiryDays: p.maxExpiryDays,
  enabled: p.enabled,
  status: toggleStatus(p.enabled, p.deletedAt),
  deletedAt: p.deletedAt?.toISOString() ?? null,
  createdAt: p.createdAt.toISOString(),
});

export interface ProfileInput {
  readonly description?: string | undefined;
  readonly allowedAuthModes?: readonly ClientAuthMode[] | undefined;
  readonly allowedTokenAuthMethods?: readonly string[] | undefined;
  readonly defaultScopes?: readonly string[] | undefined;
  readonly requireIp?: boolean | undefined;
  readonly rateLimitPerMinute?: number | undefined;
  readonly burst?: number | undefined;
  readonly requireExpiry?: boolean | undefined;
  readonly maxExpiryDays?: number | undefined;
  readonly enabled?: boolean | undefined;
  readonly status?: "active" | "disabled" | undefined;
}

const dataOf = (i: ProfileInput) => ({
  ...(i.description === undefined ? {} : { description: i.description }),
  ...(i.allowedAuthModes === undefined ? {} : { allowedAuthModes: [...i.allowedAuthModes] }),
  ...(i.allowedTokenAuthMethods === undefined
    ? {}
    : { allowedTokenAuthMethods: [...i.allowedTokenAuthMethods] }),
  ...(i.defaultScopes === undefined ? {} : { defaultScopes: [...i.defaultScopes] }),
  ...(i.requireIp === undefined ? {} : { requireIp: i.requireIp }),
  ...(i.rateLimitPerMinute === undefined ? {} : { rateLimitPerMinute: i.rateLimitPerMinute }),
  ...(i.burst === undefined ? {} : { burst: i.burst }),
  ...(i.requireExpiry === undefined ? {} : { requireExpiry: i.requireExpiry }),
  ...(i.maxExpiryDays === undefined ? {} : { maxExpiryDays: i.maxExpiryDays }),
  ...enabledPatch(i),
});

@Injectable()
export class AdminClientProfilesService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly audit: AuditService,
    private readonly clock: ClockService,
  ) {}

  async list(tenantId: string, opts: ListOptions): Promise<Page<ProfileView>> {
    const limit = pageLimit(opts.limit);
    const after = decodeCursor(opts.cursor);
    const rows = await this.prisma.clientProfile.findMany({
      where: {
        tenantId,
        ...(opts.includeDeleted === true ? {} : { deletedAt: null }),
        ...(after === undefined ? {} : { AND: [{ id: { gt: after } }] }),
      },
      orderBy: { id: "asc" },
      take: limit + 1,
    });
    return toPage(rows, limit, view);
  }

  private async find(tenantId: string, id: string): Promise<ClientProfile> {
    const row = await this.prisma.clientProfile.findFirst({
      where: { publicId: id.slice(0, 64), tenantId, deletedAt: null },
    });
    return row ?? notFound();
  }

  async get(tenantId: string, id: string): Promise<ProfileView> {
    return view(await this.find(tenantId, id));
  }

  async create(
    admin: AdminPrincipal,
    input: ProfileInput & { name: string },
  ): Promise<ProfileView> {
    try {
      const row = await this.prisma.clientProfile.create({
        data: {
          tenantId: admin.tenantId,
          name: input.name,
          allowedAuthModes: [...(input.allowedAuthModes ?? [])],
          ...dataOf(input),
        },
      });
      await this.record(admin, "create", row.publicId);
      return view(row);
    } catch (e) {
      if (isUniqueViolation(e)) throw new ConflictException();
      throw e;
    }
  }

  async update(admin: AdminPrincipal, id: string, input: ProfileInput): Promise<ProfileView> {
    const row = await this.find(admin.tenantId, id);
    const next: ClientProfile = { ...row, ...dataOf(input) };
    await this.assertClientsStayWithin(admin.tenantId, next);
    const updated = await this.prisma.clientProfile.update({
      where: { id: row.id },
      data: dataOf(input),
    });
    await this.record(admin, "update", row.publicId);
    return view(updated);
  }

  async remove(admin: AdminPrincipal, id: string): Promise<void> {
    const row = await this.find(admin.tenantId, id);
    const live = await this.prisma.apiClient.count({
      where: { profileId: row.id, deletedAt: null },
    });
    if (live > 0) throw new ConflictException();
    // Borrado lógico: queda inhabilitado y con `deletedAt` (el nombre se puede reutilizar).
    await this.prisma.clientProfile.update({
      where: { id: row.id },
      data: { enabled: false, deletedAt: this.clock.nowDate() },
    });
    await this.record(admin, "delete", row.publicId);
  }

  /** Ningún cliente vivo del perfil puede quedar fuera del techo del perfil editado. */
  private async assertClientsStayWithin(tenantId: string, profile: ClientProfile): Promise<void> {
    const clients = await this.prisma.apiClient.findMany({
      where: { tenantId, profileId: profile.id, deletedAt: null },
    });
    const now = this.clock.nowDate();
    const offenders = clients.filter(
      (c) =>
        settingsViolations(
          { ...profile, enabled: true },
          {
            allowedAuthModes: c.allowedAuthModes,
            scopes: c.scopes,
            allowedIps: c.allowedIps,
            rateLimitPerMinute: c.rateLimitPerMinute,
            burst: c.burst,
            // Un vencimiento ya vigente no se vuelve a juzgar contra "no en el pasado".
            expiresAt:
              c.expiresAt !== null && c.expiresAt.getTime() <= now.getTime() ? null : c.expiresAt,
            tokenAuthMethod: undefined,
          },
          now,
        ).length > 0,
    );
    if (offenders.length > 0) {
      throw new PolicyViolationException("PROFILE_WOULD_BE_VIOLATED", ["CLIENTS_OUT_OF_POLICY"]);
    }
  }

  private record(admin: AdminPrincipal, action: string, publicId: string): Promise<void> {
    return this.audit.recordSafe({
      scope: `tenant:${admin.tenantPublicId}`,
      tenantId: admin.tenantId,
      actor: `user:${admin.userPublicId}`,
      action: `admin.client-profiles.${action}`,
      resource: `client-profile:${publicId}`,
      outcome: "success",
    });
  }
}
