// API de interacción que consume login-ui (`/v1/interactions/:id`). Capa `api`.
// El `interaction_id` opaco es la credencial de la pantalla: sin él, 404 (no se distingue
// inexistente de vencido). Las operaciones que cambian estado exigen CSRF firmado (ligado al id)
// y `Origin`/`Sec-Fetch-Site` válidos. Nunca devuelve códigos ni tokens: el final del flujo es
// una navegación a `/oauth2/authorize/resume`.
import { Body, Controller, Get, HttpCode, Param, Post, Req, Res, UseGuards } from "@nestjs/common";
import { Throttle } from "@nestjs/throttler";
import {
  ArrayMaxSize,
  IsArray,
  IsBoolean,
  IsEmail,
  IsObject,
  IsString,
  MaxLength,
  MinLength,
} from "class-validator";
import type { Request, Response } from "express";
import { Public } from "../common/decorators/public.decorator";
import { Honeypot } from "../common/http/honeypot.interceptor";
import { CaptchaGuard, RequireCaptcha } from "../modules/captcha/captcha.guard";
import { FederationService } from "../modules/federation/federation.service";
import { InteractionBindingGuard } from "../modules/interaction/interaction-binding.guard";
import { InteractionService } from "../modules/interaction/interaction.service";
import { PasskeyLoginService } from "../modules/interaction/passkey-login.service";
import { InteractionCsrfGuard } from "../modules/session/csrf.guards";
import { CsrfService } from "../modules/session/csrf.service";
import { STRICT } from "./strict-throttle";

export class LoginDto {
  @IsEmail()
  @MaxLength(254)
  email!: string;

  @IsString()
  @MinLength(1)
  @MaxLength(128)
  password!: string;
}

export class FederateDto {
  @IsString()
  @MinLength(1)
  @MaxLength(64)
  sourceId!: string;
}

export class PasskeyVerifyDto {
  @IsObject()
  response!: Record<string, unknown>;
}

export class ConsentDto {
  @IsBoolean()
  approve!: boolean;
}

/** Ids públicos de los documentos legales que la persona marcó como aceptados. */
export class AcceptTermsDto {
  @IsArray()
  @ArrayMaxSize(10)
  @IsString({ each: true })
  @MaxLength(64, { each: true })
  accepted!: string[];
}

const ID_MAX = 128;

// Binding al navegador (20d): el guard de clase corre antes que CSRF y captcha en TODOS los pasos.
@Public()
@UseGuards(InteractionBindingGuard)
@Controller("v1/interactions")
export class InteractionController {
  constructor(
    private readonly interactions: InteractionService,
    private readonly csrf: CsrfService,
    private readonly federation: FederationService,
    private readonly passkeys: PasskeyLoginService,
  ) {}

  private guard(req: Request, id: string): void {
    const h = req.headers;
    this.csrf.assertRequest(
      {
        csrfToken: typeof h["x-csrf-token"] === "string" ? h["x-csrf-token"] : undefined,
        origin: typeof h.origin === "string" ? h.origin : undefined,
        secFetchSite: typeof h["sec-fetch-site"] === "string" ? h["sec-fetch-site"] : undefined,
      },
      id,
      this.csrf.interactionOrigins(),
    );
  }

  @Get(":id")
  async describe(@Param("id") id: string): Promise<unknown> {
    const loaded = await this.interactions.load(id.slice(0, ID_MAX));
    return {
      ...(await this.interactions.view(loaded)),
      csrfToken: this.csrf.issue(id.slice(0, ID_MAX)),
    };
  }

  /** Avisos no bloqueantes tras el login (solo con la interacción ya autenticada; si no, 404). */
  @Get(":id/notices")
  @Throttle(STRICT)
  notices(@Param("id") id: string): Promise<unknown> {
    return this.interactions.noticesView(id.slice(0, ID_MAX));
  }

  /** Documentos pendientes de aceptación (solo con la interacción ya autenticada; si no, 404). */
  @Get(":id/terms")
  @Throttle(STRICT)
  terms(@Param("id") id: string): Promise<unknown> {
    return this.interactions.termsView(id.slice(0, ID_MAX));
  }

  @Post(":id/terms")
  @HttpCode(200)
  acceptTerms(
    @Req() req: Request,
    @Param("id") id: string,
    @Body() dto: AcceptTermsDto,
  ): Promise<unknown> {
    this.guard(req, id);
    return this.interactions.acceptTerms(id.slice(0, ID_MAX), dto.accepted);
  }

  /** Rechazar los términos cancela la interacción con `access_denied`. */
  @Post(":id/terms/decline")
  @HttpCode(200)
  declineTerms(@Req() req: Request, @Param("id") id: string): Promise<unknown> {
    this.guard(req, id);
    return this.interactions.declineTerms(id.slice(0, ID_MAX));
  }

  @Post(":id/login")
  @HttpCode(200)
  @RequireCaptcha("login")
  @Honeypot("unauthorized")
  // CSRF y Origin ANTES del captcha: un CSRF vencido no quema el token de un solo uso.
  @UseGuards(InteractionCsrfGuard, CaptchaGuard)
  async login(
    @Req() req: Request,
    @Res({ passthrough: true }) res: Response,
    @Param("id") id: string,
    @Body() dto: LoginDto,
  ): Promise<unknown> {
    const { next, sso } = await this.interactions.login(id, dto.email, dto.password, req.ip);
    if (sso !== undefined) res.append("Set-Cookie", sso.setCookie);
    return next;
  }

  /** Passkey como primer factor: opciones de una credencial descubrible (tenant con passkey). */
  @Post(":id/passkey/options")
  @HttpCode(200)
  @Throttle(STRICT)
  passkeyOptions(@Req() req: Request, @Param("id") id: string): Promise<unknown> {
    this.guard(req, id);
    return this.passkeys.options(id.slice(0, ID_MAX));
  }

  @Post(":id/passkey/verify")
  @HttpCode(200)
  @Throttle(STRICT)
  async passkeyVerify(
    @Req() req: Request,
    @Res({ passthrough: true }) res: Response,
    @Param("id") id: string,
    @Body() dto: PasskeyVerifyDto,
  ): Promise<unknown> {
    this.guard(req, id);
    const { next, sso } = await this.passkeys.verify(id.slice(0, ID_MAX), dto.response);
    if (sso !== undefined) res.append("Set-Cookie", sso.setCookie);
    return next;
  }

  /**
   * Inicia el login con un IdP externo: responde la URL a la que navega el navegador. Es la de
   * `GET /v1/federation/start` en el origen del issuer, que fija la cookie de binding del `state` y
   * redirige al IdP (la cookie no puede fijarse por esta llamada: login-ui puede estar en otro origen).
   */
  @Post(":id/federate")
  @HttpCode(200)
  async federate(
    @Req() req: Request,
    @Param("id") id: string,
    @Body() dto: FederateDto,
  ): Promise<unknown> {
    this.guard(req, id);
    return { next: "redirect", redirectUrl: await this.federation.startUrl(id, dto.sourceId) };
  }

  @Post(":id/consent")
  @HttpCode(200)
  consent(@Req() req: Request, @Param("id") id: string, @Body() dto: ConsentDto): Promise<unknown> {
    this.guard(req, id);
    return this.interactions.consent(id, dto.approve);
  }
}
