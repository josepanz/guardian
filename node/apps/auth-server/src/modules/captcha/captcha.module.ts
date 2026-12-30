// Módulo del motor de captcha (oleada 9). Provee el motor (issue/solve/redeem/siteverify), la
// administración de sitios, el modo gateway y la exigencia por tenant. `IP_REPUTATION` es un punto
// de extensión opcional: sin proveedor enlazado, la reputación no suma al puntaje.
import { Module } from "@nestjs/common";
import { ApiClientsModule } from "../api-clients/api-clients.module";
import { OutboundModule } from "../outbound/outbound.module";
import { CaptchaAssetsService } from "./captcha-assets.service";
import { CaptchaEnforcementService } from "./captcha-enforcement.service";
import { CaptchaEventsService } from "./captcha-events.service";
import { CaptchaKeysService } from "./captcha-keys.service";
import { CaptchaMetricsService } from "./captcha-metrics.service";
import { CaptchaSiteService } from "./captcha-site.service";
import { CaptchaStoreService } from "./captcha-store.service";
import { CaptchaService } from "./captcha.service";
import { HcaptchaAdapter, RecaptchaAdapter, TurnstileAdapter } from "./gateway/gateway.adapters";
import { GatewayService } from "./gateway/gateway.service";
import { ChallengeKindRegistry } from "./kinds/registry";
import { EscalationService } from "./escalation.service";
import { ForwardedOriginService } from "./forwarded-origin.service";
import { RiskService } from "./risk.service";
import { SiteRateLimiter } from "./site-rate-limiter.service";

const PROVIDERS = [
  CaptchaKeysService,
  CaptchaMetricsService,
  CaptchaEventsService,
  CaptchaSiteService,
  CaptchaStoreService,
  CaptchaService,
  CaptchaAssetsService,
  CaptchaEnforcementService,
  ForwardedOriginService,
  ChallengeKindRegistry,
  RiskService,
  SiteRateLimiter,
  EscalationService,
  TurnstileAdapter,
  HcaptchaAdapter,
  RecaptchaAdapter,
  GatewayService,
];

@Module({ imports: [OutboundModule, ApiClientsModule], providers: PROVIDERS, exports: PROVIDERS })
export class CaptchaModule {}
