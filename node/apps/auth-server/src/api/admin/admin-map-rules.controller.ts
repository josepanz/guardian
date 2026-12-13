// API de administración de las reglas `map` de una fuente de identidad (atributo del usuario externo
// -> rol o claim). Capa `api`: solo HTTP; cada ruta declara `@RequirePermissions`. Crear o cambiar una
// regla decide qué privilegios obtiene un usuario externo: exige step-up.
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
  AdminMapRulesService,
  type MapRuleView,
} from "../../modules/admin/admin-map-rules.service";
import type { Page } from "../../modules/admin/admin-support";
import { AdminVisibilityService } from "../../modules/admin/admin-visibility.service";
import { ACR_MFA } from "../../modules/mfa/acr";
import { IncludeDeletedQuery } from "./admin-dto";
import { CreateMapRuleDto, UpdateMapRuleDto } from "./admin-gaps-dto";

const STEP_UP = { acr: ACR_MFA, maxAge: 900 } as const;

@Controller("v1/admin/tenants/:tenantId/identity-sources/:sourceId/map-rules")
export class AdminMapRulesController {
  constructor(
    private readonly rules: AdminMapRulesService,
    private readonly visibility: AdminVisibilityService,
  ) {}

  @Get()
  @RequirePermissions("identity-sources:read")
  async list(
    @CurrentAdmin() admin: AdminPrincipal,
    @Param("sourceId") sourceId: string,
    @Query() q: IncludeDeletedQuery,
  ): Promise<Page<MapRuleView>> {
    return this.rules.list(admin.tenantId, sourceId, await this.visibility.options(admin, q));
  }

  @Post()
  @RequirePermissions("identity-sources:update")
  @StepUp(STEP_UP)
  async create(
    @CurrentAdmin() admin: AdminPrincipal,
    @Param("sourceId") sourceId: string,
    @Body() dto: CreateMapRuleDto,
    @Res({ passthrough: true }) res: Response,
  ): Promise<MapRuleView> {
    res.status(201);
    return this.rules.create(admin, sourceId, dto);
  }

  @Patch(":ruleId")
  @RequirePermissions("identity-sources:update")
  @StepUp(STEP_UP)
  update(
    @CurrentAdmin() admin: AdminPrincipal,
    @Param("sourceId") sourceId: string,
    @Param("ruleId") ruleId: string,
    @Body() dto: UpdateMapRuleDto,
  ): Promise<MapRuleView> {
    return this.rules.update(admin, sourceId, ruleId, dto);
  }

  @Delete(":ruleId")
  @HttpCode(204)
  @RequirePermissions("identity-sources:update")
  remove(
    @CurrentAdmin() admin: AdminPrincipal,
    @Param("sourceId") sourceId: string,
    @Param("ruleId") ruleId: string,
  ): Promise<void> {
    return this.rules.remove(admin, sourceId, ruleId);
  }

  @Post(":ruleId/restore")
  @HttpCode(200)
  @RequirePermissions("identity-sources:update")
  restore(
    @CurrentAdmin() admin: AdminPrincipal,
    @Param("sourceId") sourceId: string,
    @Param("ruleId") ruleId: string,
  ): Promise<MapRuleView> {
    return this.rules.restore(admin, sourceId, ruleId);
  }
}
