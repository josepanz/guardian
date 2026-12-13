// API de auditoría de datos: consulta del log por tenant (con diff antes/después) y verificación de
// las cadenas (plataforma). Capa `api`: solo HTTP; cada ruta declara `@RequirePermissions`.
import { Controller, Get, HttpCode, Post, Query } from "@nestjs/common";
import { Type } from "class-transformer";
import { IsDate, IsInt, IsOptional, IsString, Matches, Max, MaxLength, Min } from "class-validator";
import { CurrentAdmin, type AdminPrincipal } from "../../common/auth/principal";
import { RequirePermissions } from "../../common/decorators/require-permissions.decorator";
import { pageLimit } from "../../modules/admin/admin-support";
import {
  DataAuditService,
  type DataAuditPage,
  type DataAuditVerifyResult,
} from "../../modules/data-audit/data-audit.service";

export class DataAuditQueryDto {
  @IsOptional()
  @IsString()
  @Matches(/^[a-z_]{1,63}$/)
  table?: string;

  @IsOptional()
  @IsString()
  @MaxLength(100)
  recordId?: string;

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
}

@Controller("v1/admin/tenants/:tenantId/data-audit")
export class AdminDataAuditController {
  constructor(private readonly dataAudit: DataAuditService) {}

  @Get()
  @RequirePermissions("data-audit:read")
  list(
    @CurrentAdmin() admin: AdminPrincipal,
    @Query() q: DataAuditQueryDto,
  ): Promise<DataAuditPage> {
    return this.dataAudit.list(admin.tenantId, {
      table: q.table,
      recordId: q.recordId,
      actor: q.actor,
      from: q.from,
      to: q.to,
      before: q.before,
      limit: pageLimit(q.limit),
    });
  }
}

@Controller("v1/admin/platform/data-audit")
export class AdminPlatformDataAuditController {
  constructor(private readonly dataAudit: DataAuditService) {}

  /** Recorre la cadena global del log, las cadenas por registro y los anclajes en `audit_event`. */
  @Post("verify")
  @HttpCode(200)
  @RequirePermissions("data-audit:verify")
  verify(): Promise<DataAuditVerifyResult> {
    return this.dataAudit.verify();
  }
}
