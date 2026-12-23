// API de administración: tenants, catálogo de permisos y membresías. Capa `api`: solo HTTP; cada
// ruta declara `@RequirePermissions` (el guard global la hace cumplir; anti-BFLA). El id de tenant
// de la ruta es el público; si el llamador no es miembro, 404.
import {
  Body,
  Controller,
  Delete,
  Get,
  HttpCode,
  Param,
  Post,
  Put,
  Query,
  Res,
  Patch,
} from "@nestjs/common";
import type { Response } from "express";
import { CurrentAdmin, type AdminPrincipal } from "../../common/auth/principal";
import { StepUp } from "../../common/decorators/step-up.decorator";
import { ACR_MFA } from "../../modules/mfa/acr";
import { RequirePermissions } from "../../common/decorators/require-permissions.decorator";
import {
  AdminMembershipsService,
  type MembershipView,
} from "../../modules/admin/admin-memberships.service";
import type { Page } from "../../modules/admin/admin-support";
import { AdminTenantsService, type TenantView } from "../../modules/admin/admin-tenants.service";
import { AdminRolesService, type PermissionView } from "../../modules/admin/admin-roles.service";
import { AdminVisibilityService } from "../../modules/admin/admin-visibility.service";
import {
  CreatePermissionDto,
  CreateTenantDto,
  IncludeDeletedQuery,
  PageQuery,
  UpdatePermissionDto,
  UpdateTenantDto,
  MembershipDto,
  UpdateMembershipDto,
} from "./admin-dto";

/** Antigüedad máxima de la autenticación para operaciones sensibles (step-up). */
const STEP_UP_MAX_AGE_SECONDS = 900;

@Controller("v1/admin/tenants")
export class AdminTenantsController {
  constructor(
    private readonly tenants: AdminTenantsService,
    private readonly visibility: AdminVisibilityService,
  ) {}

  @Get()
  @RequirePermissions("tenants:read")
  async list(
    @CurrentAdmin() admin: AdminPrincipal,
    @Query() q: IncludeDeletedQuery,
  ): Promise<Page<TenantView>> {
    return this.tenants.list(admin, await this.visibility.options(admin, q));
  }

  /**
   * Restaura un tenant borrado. El parámetro NO se llama `tenantId` a propósito: el guard no
   * resuelve tenants borrados, y los permisos se evalúan en el tenant de origen de quien llama.
   */
  @Post(":deletedTenant/restore")
  @HttpCode(200)
  @RequirePermissions("tenants:update")
  @StepUp({ acr: ACR_MFA, maxAge: STEP_UP_MAX_AGE_SECONDS })
  restore(
    @CurrentAdmin() admin: AdminPrincipal,
    @Param("deletedTenant") deletedTenant: string,
  ): Promise<TenantView> {
    return this.tenants.restore(admin, deletedTenant);
  }

  @Post()
  @RequirePermissions("tenants:create")
  @StepUp({ acr: ACR_MFA, maxAge: STEP_UP_MAX_AGE_SECONDS })
  async create(
    @CurrentAdmin() admin: AdminPrincipal,
    @Body() dto: CreateTenantDto,
    @Res({ passthrough: true }) res: Response,
  ): Promise<unknown> {
    const result = await this.tenants.create(admin, dto);
    res.status(result.status === "created" ? 201 : 202);
    return result.status === "created"
      ? result.tenant
      : { status: "pending", requestId: result.requestId };
  }

  @Get(":tenantId")
  @RequirePermissions("tenants:read")
  get(@CurrentAdmin() admin: AdminPrincipal): Promise<TenantView> {
    return this.tenants.get(admin.tenantId);
  }

  @Patch(":tenantId")
  @RequirePermissions("tenants:update")
  @StepUp({ acr: ACR_MFA, maxAge: STEP_UP_MAX_AGE_SECONDS }) // puede debilitar la política MFA
  update(@CurrentAdmin() admin: AdminPrincipal, @Body() dto: UpdateTenantDto): Promise<TenantView> {
    return this.tenants.update(admin, dto);
  }

  @Delete(":tenantId")
  @HttpCode(204)
  @RequirePermissions("tenants:delete")
  remove(@CurrentAdmin() admin: AdminPrincipal): Promise<void> {
    return this.tenants.remove(admin);
  }
}

@Controller("v1/admin/permissions")
export class AdminPermissionsController {
  constructor(
    private readonly roles: AdminRolesService,
    private readonly visibility: AdminVisibilityService,
  ) {}

  @Get()
  @RequirePermissions("permissions:read")
  async list(
    @CurrentAdmin() admin: AdminPrincipal,
    @Query() q: IncludeDeletedQuery,
  ): Promise<Page<PermissionView>> {
    return this.roles.listPermissions(await this.visibility.options(admin, q));
  }

  @Patch(":permissionId")
  @RequirePermissions("permissions:update")
  update(
    @CurrentAdmin() admin: AdminPrincipal,
    @Param("permissionId") permissionId: string,
    @Body() dto: UpdatePermissionDto,
  ): Promise<PermissionView> {
    return this.roles.updatePermission(admin, permissionId, dto);
  }

  /** Borrado lógico; un permiso asignado a un rol o a un usuario no se borra (409). */
  @Delete(":permissionId")
  @HttpCode(204)
  @RequirePermissions("permissions:delete")
  remove(
    @CurrentAdmin() admin: AdminPrincipal,
    @Param("permissionId") permissionId: string,
  ): Promise<void> {
    return this.roles.deletePermission(admin, permissionId);
  }

  @Post()
  @RequirePermissions("permissions:create")
  create(
    @CurrentAdmin() admin: AdminPrincipal,
    @Body() dto: CreatePermissionDto,
  ): Promise<PermissionView> {
    return this.roles.createPermission(admin, dto);
  }
}

@Controller("v1/admin/tenants/:tenantId/memberships")
export class AdminMembershipsController {
  constructor(private readonly memberships: AdminMembershipsService) {}

  @Get()
  @RequirePermissions("memberships:read")
  list(
    @CurrentAdmin() admin: AdminPrincipal,
    @Query() q: PageQuery,
  ): Promise<Page<MembershipView>> {
    return this.memberships.list(admin.tenantId, q);
  }

  @Put(":userId")
  @HttpCode(204)
  @RequirePermissions("memberships:create")
  add(
    @CurrentAdmin() admin: AdminPrincipal,
    @Param("userId") userId: string,
    @Body() dto: MembershipDto,
  ): Promise<void> {
    return this.memberships.add(admin, userId, dto.attributes);
  }

  /** Parche de los atributos extensibles de la membresía (`null` borra un campo). */
  @Patch(":userId")
  @RequirePermissions("memberships:update")
  update(
    @CurrentAdmin() admin: AdminPrincipal,
    @Param("userId") userId: string,
    @Body() dto: UpdateMembershipDto,
  ): Promise<MembershipView> {
    return this.memberships.updateAttributes(admin, userId, dto.attributes);
  }

  @Delete(":userId")
  @HttpCode(204)
  @RequirePermissions("memberships:delete")
  remove(@CurrentAdmin() admin: AdminPrincipal, @Param("userId") userId: string): Promise<void> {
    return this.memberships.remove(admin, userId);
  }
}
