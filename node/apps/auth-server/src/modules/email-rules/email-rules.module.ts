import { Module } from "@nestjs/common";
import { EmailRuleEvaluationService } from "./email-rule-evaluation.service";
import { EmailRulesService } from "./email-rules.service";
import { EmailRulesetsService } from "./email-rulesets.service";

const PROVIDERS = [EmailRulesetsService, EmailRulesService, EmailRuleEvaluationService];

@Module({ providers: PROVIDERS, exports: PROVIDERS })
export class EmailRulesModule {}
