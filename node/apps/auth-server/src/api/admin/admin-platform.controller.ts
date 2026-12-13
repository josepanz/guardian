// API de administración: plataforma (master keys: listar, rotar, retirar y verificar, siempre sin
// material secreto; rotar y retirar con maker-checker y step-up), ledger de notificaciones y auditoría con verificación de la cadena. Capa `api`: solo
// HTTP; cada ruta declara `@RequirePermissions`.
import { Body, Controller, Get, HttpCode, Param, ParseIntPipe, Post, Query } from "@nestjs/common";
import { Transform, Type } from "class-transformer";
import {
  IsBoolean,
  IsDate,
  IsIn,
  IsInt,
  IsOptional,
  IsString,
  Matches,
  Max,
  MaxLength,
  Min,
} from "class-validator";
import { CurrentAdmin, type AdminPrincipal } from "../../common/auth/principal";
import { RequirePermissions } from "../../common/decorators/require-permissions.decorator";
import { StepUp } from "../../common/decorators/step-up.decorator";
import { ACR_MFA } from "../../modules/mfa/acr";
import { AUDIT_LOCALES, type AuditLocale } from "../../modules/audit/audit-codes";
import {
  AdminMasterKeysService,
  type MasterKeyCheck,
  type MasterKeyPending,
} from "../../modules/admin/admin-master-keys.service";
import {
  AdminPlatformService,
  type AuditPage,
  type AuditVerifyResult,
  type MasterKeyView,
} from "../../modules/admin/admin-platform.service";
import { AdminVisibilityService } from "../../modules/admin/admin-visibility.service";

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

  /** Código del catálogo (`AUDIT_CODES`); solo coincide con eventos que lo tienen sellado. */
  @IsOptional()
  @IsString()
  @Matches(/^[A-Z][A-Z0-9_]{0,63}$/)
  code?: string;

  @IsOptional()
  @IsString()
  @MaxLength(200)
  actor?: string;

  @IsOptional()
  @Type(() => Date)
  @IsDate()
  from?: Date;

  @IsOptional()
  @Type(() => Date)
  @IsDate()
  to?: Date;

  @IsOptional()
  @IsString()
  @Matches(/^[A-Za-z0-9-]{8,64}$/)
  traceId?: string;

  @IsOptional()
  @IsIn(AUDIT_LOCALES)
  lang?: AuditLocale;

  @IsOptional()
  @Transform(({ value }: { value: unknown }) =>
    value === "true" ? true : value === "false" ? false : value,
  )
  @IsBoolean()
  includeData?: boolean;
}

export class LimitQueryDto {
  @IsOptional()
  @Type(() => Number)
  @IsInt()
  @Min(1)
  @Max(100)
  limit?: number;
}

const STEP_UP_MAX_AGE_SECONDS = 900;

export class VerifyMasterKeyDto {
  @IsOptional()
  @IsInt()
  @Min(1)
  version?: number;
}

@Controller("v1/admin/master-keys")
export class AdminMasterKeysController {
  constructor(
    private readonly platform: AdminPlatformService,
    private readonly masterKeys: AdminMasterKeysService,
  ) {}

  /** Rotación: crea una versión `pending` y un pedido de maker-checker (202); no activa nada. */
  @Post()
  @HttpCode(202)
  @RequirePermissions("master-keys:rotate")
  @StepUp({ acr: ACR_MFA, maxAge: STEP_UP_MAX_AGE_SECONDS })
  rotate(@CurrentAdmin() admin: AdminPrincipal): Promise<MasterKeyPending> {
    return this.masterKeys.rotate(admin);
  }

  /** Verifica el KCV (y la KEK) de las versiones vigentes; no cambia nada ni devuelve material. */
  @Post("verify")
  @HttpCode(200)
  @RequirePermissions("master-keys:verify")
  @StepUp({ acr: ACR_MFA, maxAge: STEP_UP_MAX_AGE_SECONDS })
  verify(
    @CurrentAdmin() admin: AdminPrincipal,
    @Body() dto: VerifyMasterKeyDto,
  ): Promise<{ items: readonly MasterKeyCheck[] }> {
    return this.masterKeys.verify(admin, dto.version);
  }

  /** Retiro de una versión `verify-only`: pedido de maker-checker (202); re-cifra al aprobarse. */
  @Post(":version/retire")
  @HttpCode(202)
  @RequirePermissions("master-keys:retire")
  @StepUp({ acr: ACR_MFA, maxAge: STEP_UP_MAX_AGE_SECONDS })
  retire(
    @CurrentAdmin() admin: AdminPrincipal,
    @Param("version", ParseIntPipe) version: number,
  ): Promise<MasterKeyPending> {
    return this.masterKeys.retire(admin, version);
  }

  @Get()
  @RequirePermissions("master-keys:read")
  list(): Promise<{ items: readonly MasterKeyView[] }> {
    return this.platform.masterKeys();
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
  constructor(
    private readonly platform: AdminPlatformService,
    private readonly visibility: AdminVisibilityService,
  ) {}

  /**
   * Eventos de seguridad con filtros por código, actor, rango y trace id. Con `includeData=true`
   * agrega los cambios de datos de cada traza (vista unificada), que exige además `data-audit:read`.
   */
  @Get()
  @RequirePermissions("audit:read")
  async list(@CurrentAdmin() admin: AdminPrincipal, @Query() q: AuditQueryDto): Promise<AuditPage> {
    if (q.includeData === true) await this.visibility.requirePermission(admin, "data-audit:read");
    return this.platform.auditEvents(admin, q);
  }

  @Post("verify")
  @HttpCode(200)
  @RequirePermissions("audit:verify")
  verify(@CurrentAdmin() admin: AdminPrincipal): Promise<AuditVerifyResult> {
    return this.platform.verifyAudit(admin);
  }
}
