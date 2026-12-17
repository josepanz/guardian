// Evaluación de emails para otros sistemas (oleada 15a): `POST /v1/email-rules/evaluate`, autenticado
// como API Client con el scope `email-rules:evaluate` (cualquier modo: Basic, API key, GRS-1 o
// client_credentials). El cliente solo ve los rulesets de SU tenant (lo ajeno es 404). Sujeto al rate
// limit por cliente (`rateLimitPerMinute` + `burst`) y al throttler global. La respuesta lleva
// `version` y `cacheTtl` para que el consumidor la cachee. Si el ruleset define `ownerClients`, solo
// esos clientes lo evalúan (los demás reciben el mismo 404 genérico).
import { Body, Controller, HttpCode, Post } from "@nestjs/common";
import { CurrentClient, type ClientPrincipal } from "../common/auth/client-principal";
import { ClientAuth, RequireScopes } from "../common/decorators/client-auth.decorator";
import {
  EmailRuleEvaluationService,
  type EmailEvaluationResponse,
} from "../modules/email-rules/email-rule-evaluation.service";
import { EvaluateEmailDto } from "./admin/admin-email-rules-dto";

@Controller("v1/email-rules")
@ClientAuth()
export class EmailRulesController {
  constructor(private readonly evaluation: EmailRuleEvaluationService) {}

  @Post("evaluate")
  @HttpCode(200)
  @RequireScopes("email-rules:evaluate")
  evaluate(
    @CurrentClient() client: ClientPrincipal,
    @Body() dto: EvaluateEmailDto,
  ): Promise<EmailEvaluationResponse> {
    return this.evaluation.evaluate(client.tenantId, dto.ruleset, dto.email, client.clientId);
  }
}
