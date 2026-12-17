// API de administración de rulesets y reglas de email, por tenant (oleada 15a). Capa `api`: solo HTTP;
// cada ruta declara `@RequirePermissions` (`email-rules:read` lee, `email-rules:write` escribe).
// Las rutas literales (`validate-pattern`) van antes que las de `:code`.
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
import type { Page } from "../../modules/admin/admin-support";
import { AdminVisibilityService } from "../../modules/admin/admin-visibility.service";
import type { RuleInput } from "../../modules/email-rules/email-rule-input";
import {
  EmailRulesService,
  type EmailRuleView,
  type ImportResult,
  type RuleListPage,
  type TestResult,
} from "../../modules/email-rules/email-rules.service";
import {
  EmailRulesetsService,
  type EmailRulesetView,
} from "../../modules/email-rules/email-rulesets.service";
import {
  CopyEmailRulesetDto,
  CreateEmailRulesetDto,
  EmailRuleDto,
  EmailRuleListQuery,
  EmailRulesetListQuery,
  ImportEmailRulesDto,
  TestEmailDto,
  UpdateEmailRuleDto,
  UpdateEmailRulesetDto,
} from "./admin-email-rules-dto";

type RuleBody = Partial<EmailRuleDto> & Partial<UpdateEmailRuleDto>;

function toInput(dto: RuleBody): Partial<RuleInput> {
  const date = (v: string | null | undefined): Date | null | undefined =>
    v === undefined ? undefined : v === null ? null : new Date(v);
  return {
    ...(dto.target === undefined ? {} : { target: dto.target }),
    ...(dto.operator === undefined ? {} : { operator: dto.operator }),
    ...(dto.pattern === undefined ? {} : { pattern: dto.pattern }),
    ...(dto.effect === undefined ? {} : { effect: dto.effect }),
    ...(dto.caseSensitive === undefined ? {} : { caseSensitive: dto.caseSensitive }),
    ...(dto.matchSubdomains === undefined ? {} : { matchSubdomains: dto.matchSubdomains }),
    ...(dto.priority === undefined ? {} : { priority: dto.priority }),
    ...(dto.validFrom === undefined ? {} : { validFrom: date(dto.validFrom) }),
    ...(dto.validUntil === undefined ? {} : { validUntil: date(dto.validUntil) }),
    ...(dto.active === undefined ? {} : { active: dto.active }),
    ...(dto.description === undefined ? {} : { description: dto.description }),
    ...(dto.reason === undefined ? {} : { reason: dto.reason }),
  };
}

const full = (dto: EmailRuleDto): RuleInput => ({
  target: dto.target,
  operator: dto.operator,
  pattern: dto.pattern,
  effect: dto.effect,
  ...toInput(dto),
});

@Controller("v1/admin/tenants/:tenantId/email-rulesets")
export class AdminEmailRulesController {
  constructor(
    private readonly rulesets: EmailRulesetsService,
    private readonly rules: EmailRulesService,
    private readonly visibility: AdminVisibilityService,
  ) {}

  // ---------------------------------------------------------------- rulesets

  @Get()
  @RequirePermissions("email-rules:read")
  async list(
    @CurrentAdmin() admin: AdminPrincipal,
    @Query() q: EmailRulesetListQuery,
  ): Promise<Page<EmailRulesetView>> {
    return this.rulesets.list(admin.tenantId, {
      ...(await this.visibility.options(admin, q)),
      q: q.q,
      status: q.status,
      mode: q.mode,
    });
  }

  @Post()
  @RequirePermissions("email-rules:write")
  async create(
    @CurrentAdmin() admin: AdminPrincipal,
    @Body() dto: CreateEmailRulesetDto,
    @Res({ passthrough: true }) res: Response,
  ): Promise<EmailRulesetView> {
    res.status(201);
    return this.rulesets.create(admin, dto);
  }

  @Post("validate-pattern")
  @HttpCode(200)
  @RequirePermissions("email-rules:read")
  validatePattern(@Body() dto: EmailRuleDto): ReturnType<EmailRulesService["validatePattern"]> {
    return this.rules.validatePattern(full(dto));
  }

  @Get(":code")
  @RequirePermissions("email-rules:read")
  async get(
    @CurrentAdmin() admin: AdminPrincipal,
    @Param("code") code: string,
  ): Promise<EmailRulesetView> {
    return this.rulesets.get(admin.tenantId, code);
  }

  @Patch(":code")
  @RequirePermissions("email-rules:write")
  update(
    @CurrentAdmin() admin: AdminPrincipal,
    @Param("code") code: string,
    @Body() dto: UpdateEmailRulesetDto,
  ): Promise<EmailRulesetView> {
    return this.rulesets.update(admin, code, dto);
  }

  @Delete(":code")
  @HttpCode(204)
  @RequirePermissions("email-rules:write")
  remove(@CurrentAdmin() admin: AdminPrincipal, @Param("code") code: string): Promise<void> {
    return this.rulesets.remove(admin, code);
  }

  @Post(":code/restore")
  @HttpCode(200)
  @RequirePermissions("email-rules:write")
  restore(
    @CurrentAdmin() admin: AdminPrincipal,
    @Param("code") code: string,
  ): Promise<EmailRulesetView> {
    return this.rulesets.restore(admin, code);
  }

  @Post(":code/copy")
  @RequirePermissions("email-rules:write")
  async copy(
    @CurrentAdmin() admin: AdminPrincipal,
    @Param("code") code: string,
    @Body() dto: CopyEmailRulesetDto,
    @Res({ passthrough: true }) res: Response,
  ): Promise<EmailRulesetView> {
    res.status(201);
    return this.rulesets.copy(admin, code, dto);
  }

  @Post(":code/test")
  @HttpCode(200)
  @RequirePermissions("email-rules:read")
  test(
    @CurrentAdmin() admin: AdminPrincipal,
    @Param("code") code: string,
    @Body() dto: TestEmailDto,
  ): Promise<TestResult> {
    return this.rules.test(admin.tenantId, code, {
      email: dto.email,
      ...(dto.draftRule === undefined ? {} : { draftRule: full(dto.draftRule) }),
    });
  }

  // ---------------------------------------------------------------- reglas

  @Get(":code/rules")
  @RequirePermissions("email-rules:read")
  async listRules(
    @CurrentAdmin() admin: AdminPrincipal,
    @Param("code") code: string,
    @Query() q: EmailRuleListQuery,
  ): Promise<RuleListPage> {
    return this.rules.list(admin.tenantId, code, {
      q: q.q,
      effect: q.effect,
      target: q.target,
      operator: q.operator,
      active: q.active,
      limit: q.limit,
      cursor: q.cursor,
      includeDeleted: await this.visibility.includeDeleted(admin, q.includeDeleted),
    });
  }

  @Post(":code/rules")
  @RequirePermissions("email-rules:write")
  async createRule(
    @CurrentAdmin() admin: AdminPrincipal,
    @Param("code") code: string,
    @Body() dto: EmailRuleDto,
    @Res({ passthrough: true }) res: Response,
  ): Promise<EmailRuleView> {
    res.status(201);
    return this.rules.create(admin, code, full(dto));
  }

  @Post(":code/rules/import")
  @HttpCode(200)
  @RequirePermissions("email-rules:write")
  importRules(
    @CurrentAdmin() admin: AdminPrincipal,
    @Param("code") code: string,
    @Body() dto: ImportEmailRulesDto,
  ): Promise<ImportResult> {
    return this.rules.import(admin, code, dto);
  }

  @Get(":code/rules/export")
  @RequirePermissions("email-rules:read")
  async exportRules(
    @CurrentAdmin() admin: AdminPrincipal,
    @Param("code") code: string,
    @Res({ passthrough: true }) res: Response,
  ): Promise<string> {
    const { filename, csv } = await this.rules.export(admin.tenantId, code);
    res.set({
      "Content-Type": "text/csv; charset=utf-8",
      "Content-Disposition": `attachment; filename="${filename}"`,
      "X-Content-Type-Options": "nosniff",
    });
    return csv;
  }

  @Patch(":code/rules/:ruleId")
  @RequirePermissions("email-rules:write")
  updateRule(
    @CurrentAdmin() admin: AdminPrincipal,
    @Param("code") code: string,
    @Param("ruleId") ruleId: string,
    @Body() dto: UpdateEmailRuleDto,
  ): Promise<EmailRuleView> {
    return this.rules.update(admin, code, ruleId, toInput(dto));
  }

  @Delete(":code/rules/:ruleId")
  @HttpCode(204)
  @RequirePermissions("email-rules:write")
  removeRule(
    @CurrentAdmin() admin: AdminPrincipal,
    @Param("code") code: string,
    @Param("ruleId") ruleId: string,
  ): Promise<void> {
    return this.rules.remove(admin, code, ruleId);
  }

  @Post(":code/rules/:ruleId/restore")
  @HttpCode(200)
  @RequirePermissions("email-rules:write")
  restoreRule(
    @CurrentAdmin() admin: AdminPrincipal,
    @Param("code") code: string,
    @Param("ruleId") ruleId: string,
  ): Promise<EmailRuleView> {
    return this.rules.restore(admin, code, ruleId);
  }
}
