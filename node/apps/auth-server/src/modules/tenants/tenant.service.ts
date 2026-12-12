// Acceso a tenants. Patrón: servicio de lectura — solo tenants activos son visibles; "no existe"
// y "suspendido" son indistinguibles hacia afuera (anti-enumeración).
import { Injectable } from "@nestjs/common";
import type { Tenant } from "@prisma/client";
import { PrismaService } from "../../core/prisma/prisma.service";

@Injectable()
export class TenantService {
  constructor(private readonly prisma: PrismaService) {}

  findActiveBySlug(slug: string): Promise<Tenant | null> {
    return this.prisma.tenant.findFirst({ where: { slug, status: "active", deletedAt: null } });
  }

  findActiveById(id: string): Promise<Tenant | null> {
    return this.prisma.tenant.findFirst({ where: { id, status: "active", deletedAt: null } });
  }

  findActiveByPublicId(publicId: string): Promise<Tenant | null> {
    return this.prisma.tenant.findFirst({ where: { publicId, status: "active", deletedAt: null } });
  }
}
