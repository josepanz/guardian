// Consumers (sistemas que llaman a las APIs) y Sources (sistemas que las exponen). Patrón: servicio
// de aplicación sobre Prisma, siempre acotado por tenant: lo ajeno y lo inexistente son 404 (anti-BOLA).
// Un consumer con API Clients vivos no se borra (409); un source se "borra" revocándolo.
import { ConflictException, Injectable } from "@nestjs/common";
import type { Consumer, Source } from "@prisma/client";
import type { AdminPrincipal } from "../../common/auth/principal";
import { PrismaService } from "../../core/prisma/prisma.service";
import { AuditService } from "../audit/audit.service";
import {
  decodeCursor,
  isUniqueViolation,
  notFound,
  pageLimit,
  toPage,
  type ListOptions,
  type Page,
} from "./admin-support";

export interface ConsumerView {
  readonly id: string;
  readonly name: string;
  readonly description: string | null;
  readonly status: string;
  readonly createdAt: string;
  readonly deletedAt: string | null;
}

export interface SourceView {
  readonly id: string;
  readonly name: string;
  readonly audience: string;
  readonly status: string;
  readonly createdAt: string;
  readonly deletedAt: string | null;
}

const consumerView = (c: Consumer): ConsumerView => ({
  id: c.publicId,
  name: c.name,
  description: c.description,
  status: c.status,
  createdAt: c.createdAt.toISOString(),
  deletedAt: c.deletedAt?.toISOString() ?? null,
});

const sourceView = (s: Source): SourceView => ({
  id: s.publicId,
  name: s.name,
  audience: s.audience,
  status: s.status,
  createdAt: s.createdAt.toISOString(),
  deletedAt: s.deletedAt?.toISOString() ?? null,
});

@Injectable()
export class AdminConsumersService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly audit: AuditService,
  ) {}

  async list(tenantId: string, opts: ListOptions): Promise<Page<ConsumerView>> {
    const limit = pageLimit(opts.limit);
    const after = decodeCursor(opts.cursor);
    const rows = await this.prisma.consumer.findMany({
      where: {
        tenantId,
        ...(opts.includeDeleted === true ? {} : { deletedAt: null }),
        ...(after === undefined ? {} : { AND: [{ id: { gt: after } }] }),
      },
      orderBy: { id: "asc" },
      take: limit + 1,
    });
    return toPage(rows, limit, consumerView);
  }

  private async find(tenantId: string, id: string, includeDeleted = false): Promise<Consumer> {
    const row = await this.prisma.consumer.findFirst({
      where: {
        publicId: id.slice(0, 64),
        tenantId,
        ...(includeDeleted ? {} : { deletedAt: null }),
      },
    });
    return row ?? notFound();
  }

  async get(tenantId: string, id: string): Promise<ConsumerView> {
    return consumerView(await this.find(tenantId, id));
  }

  async create(
    admin: AdminPrincipal,
    input: { name: string; description?: string | undefined },
  ): Promise<ConsumerView> {
    try {
      const row = await this.prisma.consumer.create({
        data: {
          tenantId: admin.tenantId,
          name: input.name,
          description: input.description ?? null,
        },
      });
      await this.record(admin, "create", row.publicId);
      return consumerView(row);
    } catch (e) {
      if (isUniqueViolation(e)) throw new ConflictException();
      throw e;
    }
  }

  async update(
    admin: AdminPrincipal,
    id: string,
    input: { name?: string; description?: string; status?: "active" | "suspended" },
  ): Promise<ConsumerView> {
    const row = await this.find(admin.tenantId, id);
    try {
      const updated = await this.prisma.consumer.update({
        where: { id: row.id },
        data: {
          ...(input.name === undefined ? {} : { name: input.name }),
          ...(input.description === undefined ? {} : { description: input.description }),
          ...(input.status === undefined ? {} : { status: input.status }),
        },
      });
      await this.record(admin, "update", row.publicId);
      return consumerView(updated);
    } catch (e) {
      if (isUniqueViolation(e)) throw new ConflictException();
      throw e;
    }
  }

  async remove(admin: AdminPrincipal, id: string): Promise<void> {
    const row = await this.find(admin.tenantId, id);
    const live = await this.prisma.apiClient.count({
      where: { consumerId: row.id, deletedAt: null },
    });
    if (live > 0) throw new ConflictException();
    await this.prisma.consumer.update({
      where: { id: row.id },
      data: { deletedAt: this.now(), status: "revoked" },
    });
    await this.record(admin, "delete", row.publicId);
  }

  /**
   * Restaura un consumer borrado: vuelve `suspended` (se reactiva a propósito con PATCH status).
   * 409 si no estaba borrado o si su nombre se reutilizó mientras tanto.
   */
  async restore(admin: AdminPrincipal, id: string): Promise<ConsumerView> {
    const row = await this.find(admin.tenantId, id, true);
    if (row.deletedAt === null) throw new ConflictException();
    try {
      const restored = await this.prisma.consumer.update({
        where: { id: row.id },
        data: { deletedAt: null, status: "suspended" },
      });
      await this.record(admin, "restore", restored.publicId);
      return consumerView(restored);
    } catch (e) {
      if (isUniqueViolation(e)) throw new ConflictException();
      throw e;
    }
  }

  private now(): Date {
    return new Date();
  }

  private record(admin: AdminPrincipal, action: string, publicId: string): Promise<void> {
    return this.audit.recordSafe({
      scope: `tenant:${admin.tenantPublicId}`,
      tenantId: admin.tenantId,
      actor: `user:${admin.userPublicId}`,
      action: `admin.consumers.${action}`,
      resource: `consumer:${publicId}`,
      outcome: "success",
    });
  }
}

@Injectable()
export class AdminM2mSourcesService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly audit: AuditService,
  ) {}

  async list(tenantId: string, opts: ListOptions): Promise<Page<SourceView>> {
    const limit = pageLimit(opts.limit);
    const after = decodeCursor(opts.cursor);
    const rows = await this.prisma.source.findMany({
      where: {
        tenantId,
        ...(opts.includeDeleted === true ? {} : { deletedAt: null }),
        ...(after === undefined ? {} : { AND: [{ id: { gt: after } }] }),
      },
      orderBy: { id: "asc" },
      take: limit + 1,
    });
    return toPage(rows, limit, sourceView);
  }

  private async find(tenantId: string, id: string, includeDeleted = false): Promise<Source> {
    const row = await this.prisma.source.findFirst({
      where: {
        publicId: id.slice(0, 64),
        tenantId,
        ...(includeDeleted ? {} : { deletedAt: null }),
      },
    });
    return row ?? notFound();
  }

  async get(tenantId: string, id: string): Promise<SourceView> {
    return sourceView(await this.find(tenantId, id));
  }

  async create(
    admin: AdminPrincipal,
    input: { name: string; audience: string },
  ): Promise<SourceView> {
    try {
      const row = await this.prisma.source.create({
        data: { tenantId: admin.tenantId, name: input.name, audience: input.audience },
      });
      await this.record(admin, "create", row.publicId);
      return sourceView(row);
    } catch (e) {
      if (isUniqueViolation(e)) throw new ConflictException();
      throw e;
    }
  }

  async update(
    admin: AdminPrincipal,
    id: string,
    input: { name?: string; audience?: string; status?: "active" | "suspended" },
  ): Promise<SourceView> {
    const row = await this.find(admin.tenantId, id);
    if (row.status === "revoked") throw new ConflictException();
    try {
      const updated = await this.prisma.source.update({
        where: { id: row.id },
        data: {
          ...(input.name === undefined ? {} : { name: input.name }),
          ...(input.audience === undefined ? {} : { audience: input.audience }),
          ...(input.status === undefined ? {} : { status: input.status }),
        },
      });
      await this.record(admin, "update", row.publicId);
      return sourceView(updated);
    } catch (e) {
      if (isUniqueViolation(e)) throw new ConflictException();
      throw e;
    }
  }

  /** Borrado lógico: el source queda `revoked` con `deleted_at` (la audiencia no se reutiliza). */
  async remove(admin: AdminPrincipal, id: string): Promise<void> {
    const row = await this.find(admin.tenantId, id);
    await this.prisma.source.update({
      where: { id: row.id },
      data: { status: "revoked", deletedAt: new Date() },
    });
    await this.record(admin, "delete", row.publicId);
  }

  /** Restaura un source borrado: vuelve `suspended` (se reactiva a propósito). 409 si no estaba borrado. */
  async restore(admin: AdminPrincipal, id: string): Promise<SourceView> {
    const row = await this.find(admin.tenantId, id, true);
    if (row.deletedAt === null) throw new ConflictException();
    const restored = await this.prisma.source.update({
      where: { id: row.id },
      data: { deletedAt: null, status: "suspended" },
    });
    await this.record(admin, "restore", restored.publicId);
    return sourceView(restored);
  }

  private record(admin: AdminPrincipal, action: string, publicId: string): Promise<void> {
    return this.audit.recordSafe({
      scope: `tenant:${admin.tenantPublicId}`,
      tenantId: admin.tenantId,
      actor: `user:${admin.userPublicId}`,
      action: `admin.sources.${action}`,
      resource: `source:${publicId}`,
      outcome: "success",
    });
  }
}
