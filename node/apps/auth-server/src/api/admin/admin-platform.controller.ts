// API de administración: plataforma (master keys y proveedores, solo lectura y sin material
// secreto), ledger de notificaciones y auditoría con verificación de la cadena. Capa `api`: solo
// HTTP; cada ruta declara `@RequirePermissions`.
import { Controller, Get, HttpCode, Post, Query } from "@nestjs/common";
import { Type } from "class-transformer";
import { IsIn, IsInt, IsOptional, IsString, Max, MaxLength, Min } from "class-validator";
import { CurrentAdmin, type AdminPrincipal } from "../../common/auth/principal";
import { RequirePermissions } from "../../common/decorators/require-permissions.decorator";
import {
  AdminPlatformService,
  type AuditPage,
  type AuditVerifyResult,
  type MasterKeyView,
} from "../../modules/admin/admin-platform.service";

export class AuditQueryDto {
  @IsOptional()
  @Type(() => Number)
  @IsInt()
  @Min(1)
  before?: number;

  @IsOptional()
  @Type(() => Number)
  @IsInt()
  @Min(1)
  @Max(100)
  limit?: number;

  @IsOptional()
  @IsString()
  @MaxLength(60)
  action?: string;

  @IsOptional()
  @IsIn(["success", "failure", "denied"])
  outcome?: "success" | "failure" | "denied";
}

export class LimitQueryDto {
  @IsOptional()
  @Type(() => Number)
  @IsInt()
  @Min(1)
  @Max(100)
  limit?: number;
}

@Controller("v1/admin/master-keys")
export class AdminMasterKeysController {
  constructor(private readonly platform: AdminPlatformService) {}

  @Get()
  @RequirePermissions("master-keys:read")
  list(): Promise<{ items: readonly MasterKeyView[] }> {
    return this.platform.masterKeys();
  }
}

@Controller("v1/admin/notification-providers")
export class AdminNotificationProvidersController {
  constructor(private readonly platform: AdminPlatformService) {}

  @Get()
  @RequirePermissions("notification-providers:read")
  list(): unknown {
    return this.platform.providers();
  }
}

@Controller("v1/admin/tenants/:tenantId/notifications")
export class AdminNotificationsController {
  constructor(private readonly platform: AdminPlatformService) {}

  @Get()
  @RequirePermissions("notifications:read")
  list(@CurrentAdmin() admin: AdminPrincipal, @Query() q: LimitQueryDto): Promise<unknown> {
    return this.platform.ledger(admin, q.limit);
  }
}

@Controller("v1/admin/tenants/:tenantId/audit")
export class AdminAuditController {
  constructor(private readonly platform: AdminPlatformService) {}

  @Get()
  @RequirePermissions("audit:read")
  list(@CurrentAdmin() admin: AdminPrincipal, @Query() q: AuditQueryDto): Promise<AuditPage> {
    return this.platform.auditEvents(admin, q);
  }

  @Post("verify")
  @HttpCode(200)
  @RequirePermissions("audit:verify")
  verify(@CurrentAdmin() admin: AdminPrincipal): Promise<AuditVerifyResult> {
    return this.platform.verifyAudit(admin);
  }
}
