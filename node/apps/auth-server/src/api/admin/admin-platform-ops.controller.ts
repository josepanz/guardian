// API de administración de operaciones de PLATAFORMA (recursos globales, no de un tenant): claves de
// firma de tokens y purga bajo demanda. Capa `api`: solo HTTP; cada ruta declara `@RequirePermissions`
// (permisos de plataforma: un administrador de tenant no los tiene). Las claves nunca devuelven
// material privado. Rotar, retirar y purgar exigen step-up.
import { Body, Controller, Get, HttpCode, Param, Post } from "@nestjs/common";
import { IsIn, IsOptional } from "class-validator";
import { CurrentAdmin, type AdminPrincipal } from "../../common/auth/principal";
import { RequirePermissions } from "../../common/decorators/require-permissions.decorator";
import { StepUp } from "../../common/decorators/step-up.decorator";
import { AdminMaintenanceService } from "../../modules/admin/admin-maintenance.service";
import { AdminSigningKeysService } from "../../modules/admin/admin-signing-keys.service";
import type { PurgeResult } from "../../modules/maintenance/purge.service";
import { ACR_MFA } from "../../modules/mfa/acr";
import type { SigningKeyView } from "../../modules/signing-keys/signing-keys.service";

/** `family`: `classic` (default) o `pq` (clave ML-DSA-65 de los perfiles `hybrid` y `pq`). */
export class RotateSigningKeyDto {
  @IsOptional()
  @IsIn(["classic", "pq"])
  family?: "classic" | "pq";
}

const STEP_UP = { acr: ACR_MFA, maxAge: 900 } as const;

@Controller("v1/admin/signing-keys")
export class AdminSigningKeysController {
  constructor(private readonly keys: AdminSigningKeysService) {}

  @Get()
  @RequirePermissions("signing-keys:read")
  list(): Promise<{ items: readonly SigningKeyView[] }> {
    return this.keys.list();
  }

  /** Pre-publica la clave siguiente en la JWKS; se activa al cumplirse el margen de pre-publicación. */
  @Post("rotate")
  @HttpCode(202)
  @RequirePermissions("signing-keys:rotate")
  @StepUp(STEP_UP)
  rotate(
    @CurrentAdmin() admin: AdminPrincipal,
    @Body() dto: RotateSigningKeyDto,
  ): Promise<SigningKeyView> {
    return this.keys.rotate(admin, dto.family ?? "classic");
  }

  /** Cancela una pendiente o corta la publicación de una retirada; la activa no se retira. */
  @Post(":kid/retire")
  @HttpCode(204)
  @RequirePermissions("signing-keys:retire")
  @StepUp(STEP_UP)
  retire(@CurrentAdmin() admin: AdminPrincipal, @Param("kid") kid: string): Promise<void> {
    return this.keys.retire(admin, kid);
  }
}

@Controller("v1/admin/maintenance")
export class AdminMaintenanceController {
  constructor(private readonly maintenance: AdminMaintenanceService) {}

  /** Dispara la purga de filas vencidas (la misma tarea del job y del CronJob); solo devuelve conteos. */
  @Post("purge")
  @HttpCode(200)
  @RequirePermissions("maintenance:purge")
  @StepUp(STEP_UP)
  purge(@CurrentAdmin() admin: AdminPrincipal): Promise<PurgeResult> {
    return this.maintenance.runPurge(admin);
  }
}
