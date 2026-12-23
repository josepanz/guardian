// API pública del captcha (`/captcha/v1`). Capa `api`: solo HTTP; la lógica vive en modules/captcha.
//   POST issue | solve | redeem   flujo del widget (desde el iframe, mismo origen: sin CORS)
//   POST siteverify               compatible con Turnstile; autentica con la secreta del sitio
//   GET  api.js                   script del widget (API de Turnstile: render, reset, getResponse, remove)
//   GET  frame                    documento del iframe aislado, con `frame-ancestors` del sitio
// Todas son @Public (no hay sesión) y tienen rate limit propio por familia. Errores genéricos.
import {
  Body,
  Controller,
  Get,
  Header,
  HttpCode,
  NotFoundException,
  Post,
  Query,
  Req,
  Res,
} from "@nestjs/common";
import { Throttle } from "@nestjs/throttler";
import type { Request, Response } from "express";
import { Public } from "../common/decorators/public.decorator";
import {
  CaptchaAssetsService,
  frameCsp,
  frameHtml,
} from "../modules/captcha/captcha-assets.service";
import {
  CaptchaEnforcementService,
  type TenantCaptchaPolicy,
} from "../modules/captcha/captcha-enforcement.service";
import { CaptchaSiteService } from "../modules/captcha/captcha-site.service";
import { runWithClientUserAgent } from "../modules/captcha/client-context";
import {
  CaptchaService,
  type IssueResult,
  type SolveResult,
} from "../modules/captcha/captcha.service";
import { DEFAULT_ACTION } from "../modules/captcha/captcha.types";
import { hostOfOrigin, hostAllowed } from "../modules/captcha/hosts";
import { readSiteConfig } from "../modules/captcha/site-config";
import { TenantService } from "../modules/tenants/tenant.service";
import { captchaThrottle } from "./captcha-throttle";
import { FrameQuery, IssueDto, RedeemDto, SiteverifyDto, SolveDto } from "./captcha-dto";

@Public()
@Controller("captcha/v1")
export class CaptchaController {
  constructor(
    private readonly captcha: CaptchaService,
    private readonly sites: CaptchaSiteService,
    private readonly assets: CaptchaAssetsService,
  ) {}

  @Post("issue")
  @HttpCode(200)
  @Throttle(captchaThrottle("issue"))
  issue(@Req() req: Request, @Body() dto: IssueDto): Promise<IssueResult> {
    return runWithClientUserAgent(req.get("user-agent"), () =>
      this.captcha.issue(
        {
          siteKey: dto.sitekey,
          host: dto.host,
          action: dto.action,
          locale: dto.locale,
          honeypot: dto.hp,
        },
        req.ip,
        { userAgent: req.get("user-agent"), acceptLanguage: req.get("accept-language") },
      ),
    );
  }

  @Post("solve")
  @HttpCode(200)
  @Throttle(captchaThrottle("redeem"))
  solve(@Req() req: Request, @Body() dto: SolveDto): Promise<SolveResult> {
    return runWithClientUserAgent(req.get("user-agent"), () =>
      this.captcha.solve(
        { siteKey: dto.sitekey, challenge: dto.challenge, answer: dto.answer, honeypot: dto.hp },
        req.ip,
      ),
    );
  }

  @Post("redeem")
  @HttpCode(200)
  @Throttle(captchaThrottle("redeem"))
  redeem(
    @Req() req: Request,
    @Body() dto: RedeemDto,
  ): Promise<{ token: string; expiresAt: number }> {
    return runWithClientUserAgent(req.get("user-agent"), () =>
      this.captcha.redeem(
        { siteKey: dto.sitekey, ticket: dto.ticket, signals: dto.signals },
        req.ip,
      ),
    );
  }

  @Post("siteverify")
  @HttpCode(200)
  @Throttle(captchaThrottle("siteverify"))
  siteverify(@Body() dto: SiteverifyDto): Promise<Record<string, unknown>> {
    return this.captcha.siteverify({
      secret: dto.secret,
      response: dto.response,
      remoteip: dto.remoteip,
      idempotencyKey: dto.idempotency_key,
    });
  }

  @Get("api.js")
  script(@Res() res: Response): void {
    const bundle = this.assets.script();
    if (bundle === undefined) {
      res.status(503).type("text/plain").send("unavailable");
      return;
    }
    res
      .status(200)
      .set({
        "Content-Type": "application/javascript; charset=utf-8",
        "Cache-Control": "public, max-age=300",
        "Cross-Origin-Resource-Policy": "cross-origin",
      })
      .send(bundle);
  }

  @Get("frame")
  async frame(@Query() q: FrameQuery, @Res() res: Response): Promise<void> {
    const site = await this.sites.findBySiteKey(q.sitekey);
    const host = hostOfOrigin(q.origin);
    if (site === null || host === undefined || !hostAllowed(host, site.allowedHosts)) {
      throw new NotFoundException();
    }
    const config = readSiteConfig(site.config);
    res.removeHeader("X-Frame-Options");
    res
      .status(200)
      .set({
        "Content-Type": "text/html; charset=utf-8",
        "Content-Security-Policy": frameCsp(site.allowedHosts, config),
        // Embebible bajo COEP `credentialless` de login-ui aunque se sirva desde otro origen; quién
        // puede enmarcarlo lo decide `frame-ancestors` (hostnames del sitio).
        "Cross-Origin-Resource-Policy": "cross-origin",
      })
      .send(
        frameHtml({
          siteKey: q.sitekey,
          parentOrigin: q.origin,
          action: q.action ?? DEFAULT_ACTION,
          locale: q.locale ?? config.defaultLocale,
          theme: {
            ...(q.theme === undefined ? {} : { theme: q.theme }),
            ...(q.primary === undefined ? {} : { primary: q.primary.toLowerCase() }),
            ...(q.radius === undefined ? {} : { radius: q.radius }),
          },
          widget: {
            mode: q.mode ?? config.widget.mode,
            ...(q.execution === undefined ? {} : { execution: q.execution }),
            ...(q.size === undefined ? {} : { size: q.size }),
          },
        }),
      );
  }
}

/** Política de captcha de un tenant para login-ui: qué acciones lo exigen y con qué sitekey. */
@Public()
@Controller("v1/tenants")
export class TenantCaptchaController {
  constructor(
    private readonly tenants: TenantService,
    private readonly enforcement: CaptchaEnforcementService,
  ) {}

  @Get(":slug/captcha")
  @Header("Cache-Control", "no-store")
  async policy(@Req() req: Request): Promise<TenantCaptchaPolicy> {
    const slug = (req.params as Readonly<Record<string, string | undefined>>).slug ?? "";
    const tenant = await this.tenants.findActiveBySlug(slug.slice(0, 64));
    if (tenant === null) throw new NotFoundException();
    return this.enforcement.policyFor(tenant.id);
  }
}
