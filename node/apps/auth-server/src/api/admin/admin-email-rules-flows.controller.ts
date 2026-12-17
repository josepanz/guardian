// Uso de las reglas de email en los flujos propios de guardian (oleada 16a), por tenant:
// `GET/PUT /v1/admin/tenants/:tenantId/email-rules-flows`. Capa `api`: solo HTTP. El PUT reemplaza el
// documento `{ register?, adminCreate? }` (cada uno `{ ruleset, mode: off|shadow|enforce }`); no hay
// flujo `invite` porque guardian no tiene invitaciones por email.
import { Body, Controller, Get, HttpCode, Put } from "@nestjs/common";
import { CurrentAdmin, type AdminPrincipal } from "../../common/auth/principal";
import { RequirePermissions } from "../../common/decorators/require-permissions.decorator";
import { EmailRuleFlowsService } from "../../modules/email-rules/email-rule-flows.service";
import type { EmailFlowsConfig } from "../../modules/email-rules/email-rule-flows";
import { EmailRulesFlowsDto } from "./admin-email-rules-dto";

@Controller("v1/admin/tenants/:tenantId/email-rules-flows")
export class AdminEmailRulesFlowsController {
  constructor(private readonly flows: EmailRuleFlowsService) {}

  @Get()
  @RequirePermissions("email-rules:read")
  get(@CurrentAdmin() admin: AdminPrincipal): Promise<EmailFlowsConfig> {
    return this.flows.config(admin.tenantId);
  }

  @Put()
  @HttpCode(200)
  @RequirePermissions("email-rules:write")
  put(
    @CurrentAdmin() admin: AdminPrincipal,
    @Body() dto: EmailRulesFlowsDto,
  ): Promise<EmailFlowsConfig> {
    return this.flows.put(admin, { register: dto.register, adminCreate: dto.adminCreate });
  }
}
