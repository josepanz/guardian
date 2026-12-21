// API de administración: fuentes de identidad, rulesets JIT y maker-checker (capa `api`). Cada
// ruta declara `@RequirePermissions`. Los secretos de una fuente jamás se devuelven; solo la
// clave compartida de un `remote_verifier` recién generada, una única vez.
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
import { StepUp } from "../../common/decorators/step-up.decorator";
import { ACR_MFA } from "../../modules/mfa/acr";
import {
  AdminSourcesService,
  type RuleView,
  type SourceView,
} from "../../modules/admin/admin-sources.service";
import type { Page } from "../../modules/admin/admin-support";
import type { FederationPreset } from "../../modules/federation/federation-provider";
import { AdminVisibilityService } from "../../modules/admin/admin-visibility.service";
import {
  MakerCheckerService,
  type MakerCheckerPolicyView,
  type MakerCheckerView,
} from "../../modules/admin/maker-checker.service";
import { MakerCheckerPolicyDto } from "./admin-gaps-dto";
import {
  CreateRuleDto,
  CreateSourceDto,
  DecisionDto,
  MakerCheckerQuery,
  IncludeDeletedQuery,
  UpdateRuleDto,
  UpdateSourceDto,
} from "./admin-dto";

/** Antigüedad máxima de la autenticación para operaciones sensibles (step-up). */
const STEP_UP_MAX_AGE_SECONDS = 900;

@Controller("v1/admin/tenants/:tenantId/identity-sources")
export class AdminSourcesController {
  constructor(
    private readonly sources: AdminSourcesService,
    private readonly visibility: AdminVisibilityService,
  ) {}

  @Get()
  @RequirePermissions("identity-sources:read")
  async list(
    @CurrentAdmin() admin: AdminPrincipal,
    @Query() q: IncludeDeletedQuery,
  ): Promise<Page<SourceView>> {
    return this.sources.list(admin.tenantId, await this.visibility.options(admin, q));
  }

  /** Plantillas de proveedor (Google, Apple) con sus campos y los hosts de salida que hay que permitir. */
  @Get("presets")
  @RequirePermissions("identity-sources:read")
  presets(): { readonly items: readonly FederationPreset[] } {
    return { items: this.sources.presets() };
  }

  @Post()
  @RequirePermissions("identity-sources:create")
  @StepUp({ acr: ACR_MFA, maxAge: STEP_UP_MAX_AGE_SECONDS }) // define cómo se confía en un IdP externo
  async create(
    @CurrentAdmin() admin: AdminPrincipal,
    @Body() dto: CreateSourceDto,
    @Res({ passthrough: true }) res: Response,
  ): Promise<unknown> {
    res.status(201);
    const { source, secret } = await this.sources.create(admin, dto);
    return secret === undefined ? source : { ...source, secret };
  }

  @Get(":sourceId")
  @RequirePermissions("identity-sources:read")
  get(
    @CurrentAdmin() admin: AdminPrincipal,
    @Param("sourceId") sourceId: string,
  ): Promise<SourceView> {
    return this.sources.get(admin.tenantId, sourceId);
  }

  @Patch(":sourceId")
  @RequirePermissions("identity-sources:update")
  @StepUp({ acr: ACR_MFA, maxAge: STEP_UP_MAX_AGE_SECONDS }) // puede bajar la política MFA federada
  async update(
    @CurrentAdmin() admin: AdminPrincipal,
    @Param("sourceId") sourceId: string,
    @Body() dto: UpdateSourceDto,
  ): Promise<unknown> {
    const { source, secret } = await this.sources.update(admin, sourceId, dto);
    return secret === undefined ? source : { ...source, secret };
  }

  @Delete(":sourceId")
  @HttpCode(204)
  @RequirePermissions("identity-sources:delete")
  remove(
    @CurrentAdmin() admin: AdminPrincipal,
    @Param("sourceId") sourceId: string,
  ): Promise<void> {
    return this.sources.remove(admin, sourceId);
  }

  @Get(":sourceId/rules")
  @RequirePermissions("identity-sources:read")
  async listRules(
    @CurrentAdmin() admin: AdminPrincipal,
    @Param("sourceId") sourceId: string,
    @Query() q: IncludeDeletedQuery,
  ): Promise<Page<RuleView>> {
    return this.sources.listRules(
      admin.tenantId,
      sourceId,
      await this.visibility.options(admin, q),
    );
  }

  @Post(":sourceId/rules")
  @RequirePermissions("identity-sources:update")
  async createRule(
    @CurrentAdmin() admin: AdminPrincipal,
    @Param("sourceId") sourceId: string,
    @Body() dto: CreateRuleDto,
    @Res({ passthrough: true }) res: Response,
  ): Promise<RuleView> {
    res.status(201);
    return this.sources.createRule(admin, sourceId, dto);
  }

  @Patch(":sourceId/rules/:ruleId")
  @RequirePermissions("identity-sources:update")
  updateRule(
    @CurrentAdmin() admin: AdminPrincipal,
    @Param("sourceId") sourceId: string,
    @Param("ruleId") ruleId: string,
    @Body() dto: UpdateRuleDto,
  ): Promise<RuleView> {
    return this.sources.updateRule(admin, sourceId, ruleId, dto);
  }

  @Delete(":sourceId/rules/:ruleId")
  @HttpCode(204)
  @RequirePermissions("identity-sources:update")
  deleteRule(
    @CurrentAdmin() admin: AdminPrincipal,
    @Param("sourceId") sourceId: string,
    @Param("ruleId") ruleId: string,
  ): Promise<void> {
    return this.sources.deleteRule(admin, sourceId, ruleId);
  }
}

@Controller("v1/admin/tenants/:tenantId/maker-checker")
export class AdminMakerCheckerController {
  constructor(private readonly makerChecker: MakerCheckerService) {}

  @Get()
  @RequirePermissions("maker-checker:read")
  list(
    @CurrentAdmin() admin: AdminPrincipal,
    @Query() q: MakerCheckerQuery,
  ): Promise<Page<MakerCheckerView>> {
    return this.makerChecker.list(admin.tenantId, q);
  }

  /** Política de doble control del tenant: si está activo y para qué acciones. */
  @Get("policy")
  @RequirePermissions("maker-checker:read")
  policy(@CurrentAdmin() admin: AdminPrincipal): Promise<MakerCheckerPolicyView> {
    return this.makerChecker.getPolicy(admin.tenantId);
  }

  /** Reemplaza la política (lo ausente vuelve al valor de entorno / todas las acciones). */
  @Put("policy")
  @HttpCode(200)
  @RequirePermissions("maker-checker:configure")
  @StepUp({ acr: ACR_MFA, maxAge: STEP_UP_MAX_AGE_SECONDS })
  putPolicy(
    @CurrentAdmin() admin: AdminPrincipal,
    @Body() dto: MakerCheckerPolicyDto,
  ): Promise<MakerCheckerPolicyView> {
    return this.makerChecker.putPolicy(admin, dto);
  }

  @Post(":requestId/approve")
  @HttpCode(200)
  @RequirePermissions("maker-checker:approve")
  approve(
    @CurrentAdmin() admin: AdminPrincipal,
    @Param("requestId") requestId: string,
    @Body() dto: DecisionDto,
  ): Promise<MakerCheckerView> {
    return this.makerChecker.decide(admin.tenantId, admin, requestId, true, dto.reason);
  }

  @Post(":requestId/reject")
  @HttpCode(200)
  @RequirePermissions("maker-checker:approve")
  reject(
    @CurrentAdmin() admin: AdminPrincipal,
    @Param("requestId") requestId: string,
    @Body() dto: DecisionDto,
  ): Promise<MakerCheckerView> {
    return this.makerChecker.decide(admin.tenantId, admin, requestId, false, dto.reason);
  }
}
