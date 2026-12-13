// API de administración de emisores de confianza (token exchange y jwt-bearer), por tenant. Capa
// `api`: solo HTTP; cada ruta declara `@RequirePermissions`. Registrar o cambiar la confianza en un
// tercero exige step-up.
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
import { StepUp } from "../../common/decorators/step-up.decorator";
import {
  AdminTrustedIssuersService,
  type TrustedIssuerView,
} from "../../modules/admin/admin-trusted-issuers.service";
import type { Page } from "../../modules/admin/admin-support";
import { AdminVisibilityService } from "../../modules/admin/admin-visibility.service";
import { ACR_MFA } from "../../modules/mfa/acr";
import { IncludeDeletedQuery } from "./admin-dto";
import { CreateTrustedIssuerDto, StatusDto, UpdateTrustedIssuerDto } from "./admin-gaps-dto";

const STEP_UP = { acr: ACR_MFA, maxAge: 900 } as const;

@Controller("v1/admin/tenants/:tenantId/trusted-issuers")
export class AdminTrustedIssuersController {
  constructor(
    private readonly issuers: AdminTrustedIssuersService,
    private readonly visibility: AdminVisibilityService,
  ) {}

  @Get()
  @RequirePermissions("trusted-issuers:read")
  async list(
    @CurrentAdmin() admin: AdminPrincipal,
    @Query() q: IncludeDeletedQuery,
  ): Promise<Page<TrustedIssuerView>> {
    return this.issuers.list(admin.tenantId, await this.visibility.options(admin, q));
  }

  @Post()
  @RequirePermissions("trusted-issuers:create")
  @StepUp(STEP_UP)
  async create(
    @CurrentAdmin() admin: AdminPrincipal,
    @Body() dto: CreateTrustedIssuerDto,
    @Res({ passthrough: true }) res: Response,
  ): Promise<TrustedIssuerView> {
    res.status(201);
    return this.issuers.create(admin, dto);
  }

  @Get(":issuerId")
  @RequirePermissions("trusted-issuers:read")
  get(
    @CurrentAdmin() admin: AdminPrincipal,
    @Param("issuerId") issuerId: string,
  ): Promise<TrustedIssuerView> {
    return this.issuers.get(admin.tenantId, issuerId);
  }

  @Patch(":issuerId")
  @RequirePermissions("trusted-issuers:update")
  @StepUp(STEP_UP)
  update(
    @CurrentAdmin() admin: AdminPrincipal,
    @Param("issuerId") issuerId: string,
    @Body() dto: UpdateTrustedIssuerDto,
  ): Promise<TrustedIssuerView> {
    return this.issuers.update(admin, issuerId, dto);
  }

  @Patch(":issuerId/status")
  @RequirePermissions("trusted-issuers:update")
  setStatus(
    @CurrentAdmin() admin: AdminPrincipal,
    @Param("issuerId") issuerId: string,
    @Body() dto: StatusDto,
  ): Promise<TrustedIssuerView> {
    return this.issuers.setStatus(admin, issuerId, dto.status);
  }

  @Delete(":issuerId")
  @HttpCode(204)
  @RequirePermissions("trusted-issuers:delete")
  remove(
    @CurrentAdmin() admin: AdminPrincipal,
    @Param("issuerId") issuerId: string,
  ): Promise<void> {
    return this.issuers.remove(admin, issuerId);
  }

  /** Restaura un emisor borrado: vuelve `suspended`. */
  @Post(":issuerId/restore")
  @HttpCode(200)
  @RequirePermissions("trusted-issuers:update")
  restore(
    @CurrentAdmin() admin: AdminPrincipal,
    @Param("issuerId") issuerId: string,
  ): Promise<TrustedIssuerView> {
    return this.issuers.restore(admin, issuerId);
  }
}
