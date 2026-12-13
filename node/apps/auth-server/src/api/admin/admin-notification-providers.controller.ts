// API de administración de proveedores de notificación (plataforma). Capa `api`: solo HTTP. Cada
// ruta declara `@RequirePermissions` (permisos de plataforma). Los secretos son de solo escritura:
// ninguna respuesta los incluye (solo `secretConfigured`). Crear o cambiar un secreto responde 202
// con el pedido de maker-checker cuando el tenant del operador lo tiene activo.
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
import {
  IsIn,
  IsInt,
  IsObject,
  IsOptional,
  IsString,
  Length,
  Max,
  MaxLength,
  Min,
} from "class-validator";
import type { Response } from "express";
import { CurrentAdmin, type AdminPrincipal } from "../../common/auth/principal";
import { RequirePermissions } from "../../common/decorators/require-permissions.decorator";
import { StepUp } from "../../common/decorators/step-up.decorator";
import {
  AdminNotificationProvidersService,
  type ProviderView,
  type TestResult,
} from "../../modules/admin/admin-notification-providers.service";
import { AdminPlatformService } from "../../modules/admin/admin-platform.service";
import type { Page } from "../../modules/admin/admin-support";
import { AdminVisibilityService } from "../../modules/admin/admin-visibility.service";
import { ACR_MFA } from "../../modules/mfa/acr";
import { IncludeDeletedQuery } from "./admin-dto";

const STEP_UP_MAX_AGE_SECONDS = 900;

export class CreateNotificationProviderDto {
  @IsIn(["sms", "email"])
  channel!: "sms" | "email";

  /** El tipo y su pertenencia al canal los valida el servicio (422 con razón cerrada). */
  @IsString()
  @MaxLength(20)
  type!: string;

  @IsString()
  @Length(1, 64)
  name!: string;

  @IsOptional()
  @IsInt()
  @Min(0)
  @Max(10_000)
  priority?: number;

  @IsOptional()
  @IsIn(["active", "disabled"])
  status?: "active" | "disabled";

  @IsOptional()
  @IsObject()
  settings?: Record<string, unknown>;

  /** Solo escritura: se envuelve en GKB-1 y no se devuelve nunca. */
  @IsOptional()
  @IsObject()
  secret?: Record<string, unknown>;
}

export class UpdateNotificationProviderDto {
  @IsOptional()
  @IsString()
  @Length(1, 64)
  name?: string;

  @IsOptional()
  @IsInt()
  @Min(0)
  @Max(10_000)
  priority?: number;

  @IsOptional()
  @IsObject()
  settings?: Record<string, unknown>;

  @IsOptional()
  @IsObject()
  secret?: Record<string, unknown>;
}

export class NotificationProviderStatusDto {
  @IsIn(["active", "disabled"])
  status!: "active" | "disabled";
}

export class TestNotificationProviderDto {
  @IsString()
  @Length(3, 254)
  to!: string;
}

@Controller("v1/admin/notification-providers")
export class AdminNotificationProvidersController {
  constructor(
    private readonly providers: AdminNotificationProvidersService,
    private readonly platform: AdminPlatformService,
    private readonly visibility: AdminVisibilityService,
  ) {}

  /** Cadena efectiva por canal (`channels`, con el estado de cada circuito) y los proveedores de la base. */
  @Get()
  @RequirePermissions("notification-providers:read")
  async list(
    @CurrentAdmin() admin: AdminPrincipal,
    @Query() q: IncludeDeletedQuery,
  ): Promise<{ channels: unknown } & Page<ProviderView>> {
    const { channels } = await this.platform.providers();
    return { channels, ...(await this.providers.list(await this.visibility.options(admin, q))) };
  }

  @Post()
  @RequirePermissions("notification-providers:create")
  @StepUp({ acr: ACR_MFA, maxAge: STEP_UP_MAX_AGE_SECONDS })
  async create(
    @CurrentAdmin() admin: AdminPrincipal,
    @Body() dto: CreateNotificationProviderDto,
    @Res({ passthrough: true }) res: Response,
  ): Promise<unknown> {
    const result = await this.providers.create(admin, dto);
    res.status(result.status === "applied" ? 201 : 202);
    return result.status === "applied"
      ? result.provider
      : { status: "pending", requestId: result.requestId };
  }

  @Get(":providerId")
  @RequirePermissions("notification-providers:read")
  get(@Param("providerId") providerId: string): Promise<ProviderView> {
    return this.providers.get(providerId);
  }

  @Patch(":providerId")
  @RequirePermissions("notification-providers:update")
  @StepUp({ acr: ACR_MFA, maxAge: STEP_UP_MAX_AGE_SECONDS })
  async update(
    @CurrentAdmin() admin: AdminPrincipal,
    @Param("providerId") providerId: string,
    @Body() dto: UpdateNotificationProviderDto,
    @Res({ passthrough: true }) res: Response,
  ): Promise<unknown> {
    const result = await this.providers.update(admin, providerId, dto);
    res.status(result.status === "applied" ? 200 : 202);
    return result.status === "applied"
      ? result.provider
      : { status: "pending", requestId: result.requestId };
  }

  @Patch(":providerId/status")
  @RequirePermissions("notification-providers:update")
  setStatus(
    @CurrentAdmin() admin: AdminPrincipal,
    @Param("providerId") providerId: string,
    @Body() dto: NotificationProviderStatusDto,
  ): Promise<ProviderView> {
    return this.providers.setStatus(admin, providerId, dto.status);
  }

  /** Borrado lógico (y descarte del secreto). */
  @Delete(":providerId")
  @HttpCode(204)
  @RequirePermissions("notification-providers:delete")
  remove(
    @CurrentAdmin() admin: AdminPrincipal,
    @Param("providerId") providerId: string,
  ): Promise<void> {
    return this.providers.remove(admin, providerId);
  }

  /** Envía un mensaje de prueba por este proveedor (3 por minuto y proveedor; queda en el ledger y la auditoría). */
  @Post(":providerId/test")
  @HttpCode(200)
  @RequirePermissions("notification-providers:test")
  test(
    @CurrentAdmin() admin: AdminPrincipal,
    @Param("providerId") providerId: string,
    @Body() dto: TestNotificationProviderDto,
  ): Promise<TestResult> {
    return this.providers.test(admin, providerId, dto.to);
  }
}
