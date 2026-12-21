// API de administración de recursos (APIs) del integrador, su catálogo de permisos y la asignación a
// roles (oleada 18b), por tenant. Capa `api`: solo HTTP; cada ruta declara `@RequirePermissions`.
// Asignar permisos a roles y borrar un recurso cambian lo que llevan los tokens: exigen step-up.
import {
  Body,
  Controller,
  Delete,
  Get,
  HttpCode,
  Param,
  Patch,
  Post,
  Put,
  Query,
  Res,
} from "@nestjs/common";
import type { Response } from "express";
import { CurrentAdmin, type AdminPrincipal } from "../../common/auth/principal";
import { RequirePermissions } from "../../common/decorators/require-permissions.decorator";
import { StepUp } from "../../common/decorators/step-up.decorator";
import {
  AdminResourcesService,
  type ClientGrantView,
  type ResourceView,
  type RoleGrantView,
} from "../../modules/admin/admin-resources.service";
import type { Page } from "../../modules/admin/admin-support";
import { AdminVisibilityService } from "../../modules/admin/admin-visibility.service";
import { ACR_MFA } from "../../modules/mfa/acr";
import { IncludeDeletedQuery } from "./admin-dto";
import {
  AddResourcePermissionsDto,
  CreateResourceDto,
  SetRoleResourcePermissionsDto,
  UpdateResourceDto,
  UpdateResourcePermissionDto,
} from "./admin-resources-dto";

const STEP_UP = { acr: ACR_MFA, maxAge: 900 } as const;

@Controller("v1/admin/tenants/:tenantId/resources")
export class AdminResourcesController {
  constructor(
    private readonly resources: AdminResourcesService,
    private readonly visibility: AdminVisibilityService,
  ) {}

  @Get()
  @RequirePermissions("resources:read")
  async list(
    @CurrentAdmin() admin: AdminPrincipal,
    @Query() q: IncludeDeletedQuery,
  ): Promise<Page<ResourceView>> {
    return this.resources.list(admin.tenantId, await this.visibility.options(admin, q));
  }

  @Post()
  @RequirePermissions("resources:create")
  async create(
    @CurrentAdmin() admin: AdminPrincipal,
    @Body() dto: CreateResourceDto,
    @Res({ passthrough: true }) res: Response,
  ): Promise<ResourceView> {
    res.status(201);
    return this.resources.create(admin, dto);
  }

  @Get(":resourceId")
  @RequirePermissions("resources:read")
  get(
    @CurrentAdmin() admin: AdminPrincipal,
    @Param("resourceId") resourceId: string,
  ): Promise<ResourceView> {
    return this.resources.get(admin.tenantId, resourceId);
  }

  @Patch(":resourceId")
  @RequirePermissions("resources:update")
  update(
    @CurrentAdmin() admin: AdminPrincipal,
    @Param("resourceId") resourceId: string,
    @Body() dto: UpdateResourceDto,
  ): Promise<ResourceView> {
    return this.resources.update(admin, resourceId, dto);
  }

  @Delete(":resourceId")
  @HttpCode(204)
  @RequirePermissions("resources:delete")
  @StepUp(STEP_UP)
  remove(
    @CurrentAdmin() admin: AdminPrincipal,
    @Param("resourceId") resourceId: string,
  ): Promise<void> {
    return this.resources.remove(admin, resourceId);
  }

  /** Restaura un recurso borrado: vuelve `disabled` y sin asignaciones. */
  @Post(":resourceId/restore")
  @HttpCode(200)
  @RequirePermissions("resources:update")
  restore(
    @CurrentAdmin() admin: AdminPrincipal,
    @Param("resourceId") resourceId: string,
  ): Promise<ResourceView> {
    return this.resources.restore(admin, resourceId);
  }

  // ---------------------------------------------------------------- catálogo de permisos

  @Post(":resourceId/permissions")
  @RequirePermissions("resources:update")
  @HttpCode(201)
  addPermissions(
    @CurrentAdmin() admin: AdminPrincipal,
    @Param("resourceId") resourceId: string,
    @Body() dto: AddResourcePermissionsDto,
  ): Promise<ResourceView> {
    return this.resources.addPermissions(admin, resourceId, dto.permissions);
  }

  @Patch(":resourceId/permissions/:permissionId")
  @RequirePermissions("resources:update")
  updatePermission(
    @CurrentAdmin() admin: AdminPrincipal,
    @Param("resourceId") resourceId: string,
    @Param("permissionId") permissionId: string,
    @Body() dto: UpdateResourcePermissionDto,
  ): Promise<ResourceView> {
    return this.resources.updatePermission(admin, resourceId, permissionId, dto.description);
  }

  /** Borra un permiso del catálogo y sus asignaciones: deja de salir en los tokens. */
  @Delete(":resourceId/permissions/:permissionId")
  @HttpCode(204)
  @RequirePermissions("resources:update")
  @StepUp(STEP_UP)
  removePermission(
    @CurrentAdmin() admin: AdminPrincipal,
    @Param("resourceId") resourceId: string,
    @Param("permissionId") permissionId: string,
  ): Promise<void> {
    return this.resources.removePermission(admin, resourceId, permissionId);
  }

  // ---------------------------------------------------------------- asignación a roles

  @Get(":resourceId/grants")
  @RequirePermissions("resources:read")
  grants(
    @CurrentAdmin() admin: AdminPrincipal,
    @Param("resourceId") resourceId: string,
  ): Promise<readonly RoleGrantView[]> {
    return this.resources.grants(admin.tenantId, resourceId);
  }

  @Put(":resourceId/roles/:roleId/permissions")
  @RequirePermissions("resources:update")
  @StepUp(STEP_UP)
  setRolePermissions(
    @CurrentAdmin() admin: AdminPrincipal,
    @Param("resourceId") resourceId: string,
    @Param("roleId") roleId: string,
    @Body() dto: SetRoleResourcePermissionsDto,
  ): Promise<RoleGrantView> {
    return this.resources.setRolePermissions(admin, resourceId, roleId, dto.permissions);
  }

  // ---------------------------------------------------------------- asignación a clientes M2M (20e)

  @Get(":resourceId/client-grants")
  @RequirePermissions("resources:read")
  clientGrants(
    @CurrentAdmin() admin: AdminPrincipal,
    @Param("resourceId") resourceId: string,
  ): Promise<readonly ClientGrantView[]> {
    return this.resources.clientGrants(admin.tenantId, resourceId);
  }

  /** Cambia lo que llevan los tokens `client_credentials` de ese cliente: step-up como con los roles. */
  @Put(":resourceId/clients/:clientId/permissions")
  @RequirePermissions("resources:update")
  @StepUp(STEP_UP)
  setClientPermissions(
    @CurrentAdmin() admin: AdminPrincipal,
    @Param("resourceId") resourceId: string,
    @Param("clientId") clientId: string,
    @Body() dto: SetRoleResourcePermissionsDto,
  ): Promise<ClientGrantView> {
    return this.resources.setClientPermissions(admin, resourceId, clientId, dto.permissions);
  }
}
