import { Module } from "@nestjs/common";
import { EmailRuleEvaluationService } from "./email-rule-evaluation.service";
import { EmailRuleFlowsService } from "./email-rule-flows.service";
import { EmailRulesService } from "./email-rules.service";
import { EmailRulesetsService } from "./email-rulesets.service";

const PROVIDERS = [
  EmailRulesetsService,
  EmailRulesService,
  EmailRuleEvaluationService,
  EmailRuleFlowsService,
];

@Module({ providers: PROVIDERS, exports: PROVIDERS })
export class EmailRulesModule {}
