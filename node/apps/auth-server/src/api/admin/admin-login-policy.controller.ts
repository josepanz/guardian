// Política de login (intentos, backoff y bloqueos): por tenant y de plataforma (por IP). Capa
// `api`: solo HTTP. El PUT reemplaza el documento (un campo ausente vuelve al valor de entorno) y
// exige step-up porque puede debilitar la protección contra fuerza bruta.
import { Body, Controller, Get, HttpCode, Put } from "@nestjs/common";
import { IsInt, IsOptional } from "class-validator";
import { CurrentAdmin, type AdminPrincipal } from "../../common/auth/principal";
import { RequirePermissions } from "../../common/decorators/require-permissions.decorator";
import { StepUp } from "../../common/decorators/step-up.decorator";
import {
  LoginPolicyService,
  type PolicyView,
} from "../../modules/login-policy/login-policy.service";
import type { IpPolicyKey, TenantPolicyKey } from "../../modules/login-policy/login-policy";
import { ACR_MFA } from "../../modules/mfa/acr";

const STEP_UP_MAX_AGE_SECONDS = 900;

/** Solo tipos: los rangos y la regla `max >= base` los valida el servicio (422 con razones). */
export class TenantLoginPolicyDto {
  @IsOptional()
  @IsInt()
  maxFailedAttempts?: number;

  @IsOptional()
  @IsInt()
  lockoutSeconds?: number;

  @IsOptional()
  @IsInt()
  lockoutMaxSeconds?: number;
}

export class PlatformLoginPolicyDto {
  @IsOptional()
  @IsInt()
  ipMaxFailedAttempts?: number;

  @IsOptional()
  @IsInt()
  ipLockoutSeconds?: number;

  @IsOptional()
  @IsInt()
  ipLockoutMaxSeconds?: number;
}

@Controller("v1/admin/tenants/:tenantId/login-policy")
export class AdminTenantLoginPolicyController {
  constructor(private readonly policy: LoginPolicyService) {}

  @Get()
  @RequirePermissions("login-policy:read")
  get(@CurrentAdmin() admin: AdminPrincipal): Promise<PolicyView<TenantPolicyKey>> {
    return this.policy.viewTenant(admin.tenantId);
  }

  @Put()
  @HttpCode(200)
  @RequirePermissions("login-policy:update")
  @StepUp({ acr: ACR_MFA, maxAge: STEP_UP_MAX_AGE_SECONDS })
  put(
    @CurrentAdmin() admin: AdminPrincipal,
    @Body() dto: TenantLoginPolicyDto,
  ): Promise<PolicyView<TenantPolicyKey>> {
    return this.policy.putTenant(admin, Object.fromEntries(Object.entries(dto)));
  }
}

@Controller("v1/admin/platform/login-policy")
export class AdminPlatformLoginPolicyController {
  constructor(private readonly policy: LoginPolicyService) {}

  @Get()
  @RequirePermissions("platform-settings:read")
  get(): Promise<PolicyView<IpPolicyKey>> {
    return this.policy.viewPlatform();
  }

  @Put()
  @HttpCode(200)
  @RequirePermissions("platform-settings:update")
  @StepUp({ acr: ACR_MFA, maxAge: STEP_UP_MAX_AGE_SECONDS })
  put(
    @CurrentAdmin() admin: AdminPrincipal,
    @Body() dto: PlatformLoginPolicyDto,
  ): Promise<PolicyView<IpPolicyKey>> {
    return this.policy.putPlatform(admin, Object.fromEntries(Object.entries(dto)));
  }
}
