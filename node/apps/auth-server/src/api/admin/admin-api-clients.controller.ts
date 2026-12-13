// API de administración de API Clients (ciclo de vida y credenciales). Cada ruta declara
// `@RequirePermissions`. Los secretos recién emitidos (`gcs1_`, API key GAK-1) viajan UNA vez en la
// respuesta de alta, regeneración o rotación; los listados nunca los devuelven.
import {
  Body,
  Controller,
  Delete,
  Get,
  HttpCode,
  Param,
  Patch,
  Post,
  Query,
  Res,
} from "@nestjs/common";
import type { Response } from "express";
import { CurrentAdmin, type AdminPrincipal } from "../../common/auth/principal";
import { RequirePermissions } from "../../common/decorators/require-permissions.decorator";
import {
  AdminApiClientsService,
  type ApiClientView,
  type CredentialView,
  type IssuedCredentials,
} from "../../modules/admin/admin-api-clients.service";
import type { Page } from "../../modules/admin/admin-support";
import { AdminVisibilityService } from "../../modules/admin/admin-visibility.service";
import {
  AddCredentialDto,
  ApiClientListQuery,
  ApiClientStatusDto,
  CreateApiClientDto,
  RegenerateSecretDto,
  RevokeCredentialDto,
  RotateCredentialDto,
  UpdateApiClientDto,
} from "./admin-m2m-dto";

const dateOf = (v: string | null | undefined): Date | null | undefined =>
  v === undefined || v === null ? v : new Date(v);

@Controller("v1/admin/tenants/:tenantId/api-clients")
export class AdminApiClientsController {
  constructor(
    private readonly clients: AdminApiClientsService,
    private readonly visibility: AdminVisibilityService,
  ) {}

  @Get()
  @RequirePermissions("api-clients:read")
  async list(
    @CurrentAdmin() admin: AdminPrincipal,
    @Query() q: ApiClientListQuery,
  ): Promise<Page<ApiClientView>> {
    const includeDeleted = await this.visibility.includeDeleted(admin, q.includeDeleted);
    return this.clients.list(admin.tenantId, {
      limit: q.limit,
      cursor: q.cursor,
      status: q.status,
      consumerId: q.consumerId,
      includeDeleted,
    });
  }

  /** Restaura un cliente borrado (vuelve `suspended`, con sus credenciales revocadas). */
  @Post(":clientId/restore")
  @HttpCode(200)
  @RequirePermissions("api-clients:update")
  restore(
    @CurrentAdmin() admin: AdminPrincipal,
    @Param("clientId") clientId: string,
  ): Promise<ApiClientView> {
    return this.clients.restore(admin, clientId);
  }

  @Post()
  @RequirePermissions("api-clients:create")
  async create(
    @CurrentAdmin() admin: AdminPrincipal,
    @Body() dto: CreateApiClientDto,
    @Res({ passthrough: true }) res: Response,
  ): Promise<{ client: ApiClientView; credentials: IssuedCredentials }> {
    res.status(201);
    const { expiresAt, ...rest } = dto;
    return this.clients.create(admin, { ...rest, expiresAt: dateOf(expiresAt) ?? undefined });
  }

  @Get(":clientId")
  @RequirePermissions("api-clients:read")
  get(
    @CurrentAdmin() admin: AdminPrincipal,
    @Param("clientId") clientId: string,
  ): Promise<ApiClientView> {
    return this.clients.get(admin.tenantId, clientId);
  }

  @Patch(":clientId")
  @RequirePermissions("api-clients:update")
  update(
    @CurrentAdmin() admin: AdminPrincipal,
    @Param("clientId") clientId: string,
    @Body() dto: UpdateApiClientDto,
  ): Promise<{ client: ApiClientView; credentials: IssuedCredentials }> {
    const { expiresAt, ...rest } = dto;
    return this.clients.update(admin, clientId, { ...rest, expiresAt: dateOf(expiresAt) });
  }

  @Post(":clientId/status")
  @HttpCode(200)
  @RequirePermissions("api-clients:update")
  setStatus(
    @CurrentAdmin() admin: AdminPrincipal,
    @Param("clientId") clientId: string,
    @Body() dto: ApiClientStatusDto,
  ): Promise<ApiClientView> {
    return this.clients.setStatus(admin, clientId, dto);
  }

  @Delete(":clientId")
  @HttpCode(204)
  @RequirePermissions("api-clients:delete")
  remove(
    @CurrentAdmin() admin: AdminPrincipal,
    @Param("clientId") clientId: string,
  ): Promise<void> {
    return this.clients.remove(admin, clientId);
  }

  @Post(":clientId/secret/regenerate")
  @HttpCode(200)
  @RequirePermissions("api-clients:update")
  regenerate(
    @CurrentAdmin() admin: AdminPrincipal,
    @Param("clientId") clientId: string,
    @Body() dto: RegenerateSecretDto,
  ): ReturnType<AdminApiClientsService["regenerateSecret"]> {
    return this.clients.regenerateSecret(admin, clientId, dto.graceSeconds ?? 0);
  }

  @Get(":clientId/credentials")
  @RequirePermissions("api-clients:read")
  listCredentials(
    @CurrentAdmin() admin: AdminPrincipal,
    @Param("clientId") clientId: string,
  ): Promise<CredentialView[]> {
    return this.clients.listCredentials(admin.tenantId, clientId);
  }

  @Post(":clientId/credentials")
  @RequirePermissions("api-clients:update")
  async addCredential(
    @CurrentAdmin() admin: AdminPrincipal,
    @Param("clientId") clientId: string,
    @Body() dto: AddCredentialDto,
    @Res({ passthrough: true }) res: Response,
  ): Promise<IssuedCredentials> {
    res.status(201);
    return this.clients.addCredential(admin, clientId, dto);
  }

  @Post(":clientId/credentials/:kid/rotate")
  @HttpCode(200)
  @RequirePermissions("api-clients:update")
  rotateCredential(
    @CurrentAdmin() admin: AdminPrincipal,
    @Param("clientId") clientId: string,
    @Param("kid") kid: string,
    @Body() dto: RotateCredentialDto,
  ): Promise<IssuedCredentials & { generation?: number }> {
    return this.clients.rotateCredential(admin, clientId, kid, dto);
  }

  @Post(":clientId/credentials/:kid/revoke")
  @HttpCode(204)
  @RequirePermissions("api-clients:update")
  revokeCredential(
    @CurrentAdmin() admin: AdminPrincipal,
    @Param("clientId") clientId: string,
    @Param("kid") kid: string,
    @Body() dto: RevokeCredentialDto,
  ): Promise<void> {
    return this.clients.revokeCredential(admin, clientId, kid, dto.reason);
  }
}
