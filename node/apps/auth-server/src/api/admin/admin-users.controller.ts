// API de administración: usuarios, roles y asignaciones de un tenant (capa `api`). Cada ruta
// declara `@RequirePermissions`; ownership por tenant verificado en los servicios (404 para lo
// ajeno o inexistente).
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
import {
  AdminRolesService,
  type ChangeResult,
  type RoleView,
} from "../../modules/admin/admin-roles.service";
import { AdminVisibilityService } from "../../modules/admin/admin-visibility.service";
import type { Page } from "../../modules/admin/admin-support";
import {
  AdminUsersImportService,
  type ImportResult,
} from "../../modules/admin/admin-users-import.service";
import { AdminUsersService, type UserView } from "../../modules/admin/admin-users.service";
import { ACR_MFA } from "../../modules/mfa/acr";
import { StepUp } from "../../common/decorators/step-up.decorator";
import {
  AssignRoleDto,
  CreateRoleDto,
  CreateUserDto,
  GrantPermissionDto,
  IncludeDeletedQuery,
  SetRolePermissionsDto,
  UpdateRoleDto,
  UpdateUserDto,
  UsersQuery,
} from "./admin-dto";
import { ImportUsersDto } from "./admin-users-import-dto";

const IMPORT_STEP_UP = { acr: ACR_MFA, maxAge: 900 } as const;

@Controller("v1/admin/tenants/:tenantId/users")
export class AdminUsersController {
  constructor(
    private readonly users: AdminUsersService,
    private readonly roles: AdminRolesService,
    private readonly visibility: AdminVisibilityService,
    private readonly importer: AdminUsersImportService,
  ) {}

  @Get()
  @RequirePermissions("users:read")
  async list(
    @CurrentAdmin() admin: AdminPrincipal,
    @Query() q: UsersQuery,
  ): Promise<Page<UserView>> {
    return this.users.list(admin.tenantId, {
      ...(await this.visibility.options(admin, q)),
      attrKey: q.attrKey,
      attrValue: q.attrValue,
    });
  }

  @Post()
  @RequirePermissions("users:create")
  async create(
    @CurrentAdmin() admin: AdminPrincipal,
    @Body() dto: CreateUserDto,
    @Res({ passthrough: true }) res: Response,
  ): Promise<UserView> {
    res.status(201);
    return this.users.create(admin, dto);
  }

  /**
   * Importación masiva (hasta 1000 filas por llamada) con hashes heredados. Alta sensible: step-up.
   * Un usuario existente se omite (`skipped`), nunca se pisa; `dryRun` valida sin escribir.
   */
  @Post("import")
  @HttpCode(200)
  @RequirePermissions("users:import")
  @StepUp(IMPORT_STEP_UP)
  importUsers(
    @CurrentAdmin() admin: AdminPrincipal,
    @Body() dto: ImportUsersDto,
  ): Promise<ImportResult> {
    return this.importer.import(admin, dto.users, dto.dryRun === true);
  }

  @Get(":userId")
  @RequirePermissions("users:read")
  get(@CurrentAdmin() admin: AdminPrincipal, @Param("userId") userId: string): Promise<UserView> {
    return this.users.get(admin.tenantId, userId);
  }

  @Patch(":userId")
  @RequirePermissions("users:update")
  update(
    @CurrentAdmin() admin: AdminPrincipal,
    @Param("userId") userId: string,
    @Body() dto: UpdateUserDto,
  ): Promise<UserView> {
    return this.users.update(admin, userId, dto);
  }

  @Delete(":userId")
  @HttpCode(204)
  @RequirePermissions("users:delete")
  remove(@CurrentAdmin() admin: AdminPrincipal, @Param("userId") userId: string): Promise<void> {
    return this.users.remove(admin, userId);
  }

  /** Restaura un usuario borrado (vuelve `disabled`). */
  @Post(":userId/restore")
  @HttpCode(200)
  @RequirePermissions("users:update")
  restore(
    @CurrentAdmin() admin: AdminPrincipal,
    @Param("userId") userId: string,
  ): Promise<UserView> {
    return this.users.restore(admin, userId);
  }

  /** Asigna un rol (con vencimiento opcional). Rol privilegiado + maker-checker: 202 pendiente. */
  @Put(":userId/roles/:roleId")
  @RequirePermissions("roles:assign")
  async assignRole(
    @CurrentAdmin() admin: AdminPrincipal,
    @Param("userId") userId: string,
    @Param("roleId") roleId: string,
    @Body() dto: AssignRoleDto,
    @Res({ passthrough: true }) res: Response,
  ): Promise<ChangeResult> {
    const result = await this.roles.assignRole(admin, userId, roleId, dto.expiresAt);
    res.status(result.status === "pending" ? 202 : 200);
    return result;
  }

  @Delete(":userId/roles/:roleId")
  @HttpCode(204)
  @RequirePermissions("roles:assign")
  unassignRole(
    @CurrentAdmin() admin: AdminPrincipal,
    @Param("userId") userId: string,
    @Param("roleId") roleId: string,
  ): Promise<void> {
    return this.roles.unassignRole(admin, userId, roleId);
  }

  @Post(":userId/permissions")
  @RequirePermissions("permissions:assign")
  async grantPermission(
    @CurrentAdmin() admin: AdminPrincipal,
    @Param("userId") userId: string,
    @Body() dto: GrantPermissionDto,
    @Res({ passthrough: true }) res: Response,
  ): Promise<ChangeResult> {
    const result = await this.roles.grantPermission(admin, userId, dto);
    res.status(result.status === "pending" ? 202 : 201);
    return result;
  }

  @Delete(":userId/permissions/:permissionId")
  @HttpCode(204)
  @RequirePermissions("permissions:assign")
  revokePermission(
    @CurrentAdmin() admin: AdminPrincipal,
    @Param("userId") userId: string,
    @Param("permissionId") permissionId: string,
  ): Promise<void> {
    return this.roles.revokePermission(admin, userId, permissionId);
  }
}

@Controller("v1/admin/tenants/:tenantId/roles")
export class AdminRolesController {
  constructor(
    private readonly roles: AdminRolesService,
    private readonly visibility: AdminVisibilityService,
  ) {}

  @Get()
  @RequirePermissions("roles:read")
  async list(
    @CurrentAdmin() admin: AdminPrincipal,
    @Query() q: IncludeDeletedQuery,
  ): Promise<Page<RoleView>> {
    return this.roles.listRoles(admin.tenantId, await this.visibility.options(admin, q));
  }

  @Post()
  @RequirePermissions("roles:create")
  async create(
    @CurrentAdmin() admin: AdminPrincipal,
    @Body() dto: CreateRoleDto,
    @Res({ passthrough: true }) res: Response,
  ): Promise<RoleView> {
    res.status(201);
    return this.roles.createRole(admin, dto);
  }

  @Get(":roleId")
  @RequirePermissions("roles:read")
  get(@CurrentAdmin() admin: AdminPrincipal, @Param("roleId") roleId: string): Promise<RoleView> {
    return this.roles.getRole(admin.tenantId, roleId);
  }

  @Patch(":roleId")
  @RequirePermissions("roles:update")
  update(
    @CurrentAdmin() admin: AdminPrincipal,
    @Param("roleId") roleId: string,
    @Body() dto: UpdateRoleDto,
  ): Promise<RoleView> {
    return this.roles.updateRole(admin, roleId, dto);
  }

  @Put(":roleId/permissions")
  @RequirePermissions("roles:update")
  setPermissions(
    @CurrentAdmin() admin: AdminPrincipal,
    @Param("roleId") roleId: string,
    @Body() dto: SetRolePermissionsDto,
  ): Promise<RoleView> {
    return this.roles.setRolePermissions(admin, roleId, dto.permissions);
  }

  /** Restaura un rol borrado (sin sus asignaciones ni permisos anteriores). */
  @Post(":roleId/restore")
  @HttpCode(200)
  @RequirePermissions("roles:update")
  restore(
    @CurrentAdmin() admin: AdminPrincipal,
    @Param("roleId") roleId: string,
  ): Promise<RoleView> {
    return this.roles.restoreRole(admin, roleId);
  }

  @Delete(":roleId")
  @HttpCode(204)
  @RequirePermissions("roles:delete")
  remove(@CurrentAdmin() admin: AdminPrincipal, @Param("roleId") roleId: string): Promise<void> {
    return this.roles.deleteRole(admin, roleId);
  }
}
