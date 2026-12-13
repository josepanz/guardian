// API de administración M2M: Consumers, Sources y ClientProfiles (capa `api`). Cada ruta declara
// `@RequirePermissions`; "no existe" y "no es tuyo" son 404 (acotado por tenant en el servicio).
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
  AdminClientProfilesService,
  type ProfileView,
} from "../../modules/admin/admin-client-profiles.service";
import {
  AdminConsumersService,
  AdminM2mSourcesService,
  type ConsumerView,
  type SourceView,
} from "../../modules/admin/admin-consumers.service";
import type { Page } from "../../modules/admin/admin-support";
import { AdminVisibilityService } from "../../modules/admin/admin-visibility.service";
import { IncludeDeletedQuery } from "./admin-dto";
import {
  CreateConsumerDto,
  CreateM2mSourceDto,
  CreateProfileDto,
  UpdateConsumerDto,
  UpdateM2mSourceDto,
  UpdateProfileDto,
} from "./admin-m2m-dto";

@Controller("v1/admin/tenants/:tenantId/consumers")
export class AdminConsumersController {
  constructor(
    private readonly consumers: AdminConsumersService,
    private readonly visibility: AdminVisibilityService,
  ) {}

  @Get()
  @RequirePermissions("consumers:read")
  async list(
    @CurrentAdmin() admin: AdminPrincipal,
    @Query() q: IncludeDeletedQuery,
  ): Promise<Page<ConsumerView>> {
    return this.consumers.list(admin.tenantId, await this.visibility.options(admin, q));
  }

  /** Restaura un consumer borrado (vuelve `suspended`). */
  @Post(":consumerId/restore")
  @HttpCode(200)
  @RequirePermissions("consumers:update")
  restore(
    @CurrentAdmin() admin: AdminPrincipal,
    @Param("consumerId") consumerId: string,
  ): Promise<ConsumerView> {
    return this.consumers.restore(admin, consumerId);
  }

  @Post()
  @RequirePermissions("consumers:create")
  async create(
    @CurrentAdmin() admin: AdminPrincipal,
    @Body() dto: CreateConsumerDto,
    @Res({ passthrough: true }) res: Response,
  ): Promise<ConsumerView> {
    res.status(201);
    return this.consumers.create(admin, dto);
  }

  @Get(":consumerId")
  @RequirePermissions("consumers:read")
  get(
    @CurrentAdmin() admin: AdminPrincipal,
    @Param("consumerId") consumerId: string,
  ): Promise<ConsumerView> {
    return this.consumers.get(admin.tenantId, consumerId);
  }

  @Patch(":consumerId")
  @RequirePermissions("consumers:update")
  update(
    @CurrentAdmin() admin: AdminPrincipal,
    @Param("consumerId") consumerId: string,
    @Body() dto: UpdateConsumerDto,
  ): Promise<ConsumerView> {
    return this.consumers.update(admin, consumerId, dto);
  }

  @Delete(":consumerId")
  @HttpCode(204)
  @RequirePermissions("consumers:delete")
  remove(
    @CurrentAdmin() admin: AdminPrincipal,
    @Param("consumerId") consumerId: string,
  ): Promise<void> {
    return this.consumers.remove(admin, consumerId);
  }
}

@Controller("v1/admin/tenants/:tenantId/sources")
export class AdminM2mSourcesController {
  constructor(
    private readonly sources: AdminM2mSourcesService,
    private readonly visibility: AdminVisibilityService,
  ) {}

  @Get()
  @RequirePermissions("sources:read")
  async list(
    @CurrentAdmin() admin: AdminPrincipal,
    @Query() q: IncludeDeletedQuery,
  ): Promise<Page<SourceView>> {
    return this.sources.list(admin.tenantId, await this.visibility.options(admin, q));
  }

  /** Restaura un source borrado (vuelve `suspended`). */
  @Post(":sourceId/restore")
  @HttpCode(200)
  @RequirePermissions("sources:update")
  restore(
    @CurrentAdmin() admin: AdminPrincipal,
    @Param("sourceId") sourceId: string,
  ): Promise<SourceView> {
    return this.sources.restore(admin, sourceId);
  }

  @Post()
  @RequirePermissions("sources:create")
  async create(
    @CurrentAdmin() admin: AdminPrincipal,
    @Body() dto: CreateM2mSourceDto,
    @Res({ passthrough: true }) res: Response,
  ): Promise<SourceView> {
    res.status(201);
    return this.sources.create(admin, dto);
  }

  @Get(":sourceId")
  @RequirePermissions("sources:read")
  get(
    @CurrentAdmin() admin: AdminPrincipal,
    @Param("sourceId") sourceId: string,
  ): Promise<SourceView> {
    return this.sources.get(admin.tenantId, sourceId);
  }

  @Patch(":sourceId")
  @RequirePermissions("sources:update")
  update(
    @CurrentAdmin() admin: AdminPrincipal,
    @Param("sourceId") sourceId: string,
    @Body() dto: UpdateM2mSourceDto,
  ): Promise<SourceView> {
    return this.sources.update(admin, sourceId, dto);
  }

  @Delete(":sourceId")
  @HttpCode(204)
  @RequirePermissions("sources:delete")
  remove(
    @CurrentAdmin() admin: AdminPrincipal,
    @Param("sourceId") sourceId: string,
  ): Promise<void> {
    return this.sources.remove(admin, sourceId);
  }
}

@Controller("v1/admin/tenants/:tenantId/client-profiles")
export class AdminClientProfilesController {
  constructor(
    private readonly profiles: AdminClientProfilesService,
    private readonly visibility: AdminVisibilityService,
  ) {}

  @Get()
  @RequirePermissions("client-profiles:read")
  async list(
    @CurrentAdmin() admin: AdminPrincipal,
    @Query() q: IncludeDeletedQuery,
  ): Promise<Page<ProfileView>> {
    return this.profiles.list(admin.tenantId, await this.visibility.options(admin, q));
  }

  @Post()
  @RequirePermissions("client-profiles:create")
  async create(
    @CurrentAdmin() admin: AdminPrincipal,
    @Body() dto: CreateProfileDto,
    @Res({ passthrough: true }) res: Response,
  ): Promise<ProfileView> {
    res.status(201);
    return this.profiles.create(admin, dto);
  }

  @Get(":profileId")
  @RequirePermissions("client-profiles:read")
  get(
    @CurrentAdmin() admin: AdminPrincipal,
    @Param("profileId") profileId: string,
  ): Promise<ProfileView> {
    return this.profiles.get(admin.tenantId, profileId);
  }

  @Patch(":profileId")
  @RequirePermissions("client-profiles:update")
  update(
    @CurrentAdmin() admin: AdminPrincipal,
    @Param("profileId") profileId: string,
    @Body() dto: UpdateProfileDto,
  ): Promise<ProfileView> {
    return this.profiles.update(admin, profileId, dto);
  }

  @Delete(":profileId")
  @HttpCode(204)
  @RequirePermissions("client-profiles:delete")
  remove(
    @CurrentAdmin() admin: AdminPrincipal,
    @Param("profileId") profileId: string,
  ): Promise<void> {
    return this.profiles.remove(admin, profileId);
  }
}
