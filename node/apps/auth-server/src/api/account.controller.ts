// Registro, verificación de email y reset de contraseña de la fuente `internal` (pantallas de
// login-ui). Capa `api`: solo HTTP; la lógica vive en modules/users. Todas son @Public (no hay
// sesión) pero exigen `Origin`/`Sec-Fetch-Site` válidos y tienen rate limit propio, más estricto
// que el global. Las respuestas son idénticas exista o no la cuenta (anti-enumeración).
import { Body, Controller, Get, HttpCode, Param, Post, Req, UseGuards } from "@nestjs/common";
import { Throttle } from "@nestjs/throttler";
import {
  ArrayMaxSize,
  IsArray,
  IsEmail,
  IsObject,
  IsOptional,
  IsString,
  MaxLength,
  MinLength,
} from "class-validator";
import type { Request } from "express";
import { Public } from "../common/decorators/public.decorator";
import { Honeypot } from "../common/http/honeypot.interceptor";
import { CaptchaGuard, RequireCaptcha } from "../modules/captcha/captcha.guard";
import { STRICT } from "./strict-throttle";
import { OriginGuard } from "../modules/session/csrf.guards";
import { CsrfService } from "../modules/session/csrf.service";
import { AccountService } from "../modules/users/account.service";

const TOKEN_MAX = 128;
const PASSWORD_INPUT_MAX = 512;

export class RegisterDto {
  @IsEmail()
  @MaxLength(254)
  email!: string;

  @IsString()
  @MaxLength(PASSWORD_INPUT_MAX)
  password!: string;

  @IsOptional()
  @IsString()
  @MaxLength(100)
  displayName?: string;

  /** Ids públicos de los documentos legales vigentes que la persona aceptó (casillas del alta). */
  @IsOptional()
  @IsArray()
  @ArrayMaxSize(10)
  @IsString({ each: true })
  @MaxLength(64, { each: true })
  acceptedDocuments?: string[];

  /** Atributos extensibles `editableBy: self` que el alta pide (oleada 22): solo claves declaradas. */
  @IsOptional()
  @IsObject()
  attributes?: Record<string, unknown>;
}

export class VerifyEmailDto {
  @IsString()
  @MinLength(16)
  @MaxLength(TOKEN_MAX)
  token!: string;
}

export class ResetRequestDto {
  @IsEmail()
  @MaxLength(254)
  email!: string;
}

export class ResetConfirmDto {
  @IsString()
  @MinLength(16)
  @MaxLength(TOKEN_MAX)
  token!: string;

  @IsString()
  @MaxLength(PASSWORD_INPUT_MAX)
  password!: string;
}

const header = (v: string | string[] | undefined): string | undefined =>
  typeof v === "string" ? v : undefined;

@Public()
@Controller("v1/tenants/:slug")
export class AccountController {
  constructor(
    private readonly accounts: AccountService,
    private readonly csrf: CsrfService,
  ) {}

  private guard(req: Request): void {
    this.csrf.assertOriginOnly({
      origin: header(req.headers.origin),
      secFetchSite: header(req.headers["sec-fetch-site"]),
    });
  }

  /** Documentos legales vigentes que muestra el alta (404 si el registro está apagado). */
  @Get("legal")
  @Throttle(STRICT)
  legal(@Param("slug") slug: string): Promise<unknown> {
    return this.accounts.legalDocuments(slug);
  }

  /** Campos extensibles (`editableBy: self`, obligatorios) que el alta pide (404 si el registro está apagado). */
  @Get("register-fields")
  @Throttle(STRICT)
  registerFields(@Param("slug") slug: string): Promise<unknown> {
    return this.accounts.registrationFields(slug);
  }

  @Post("register")
  @HttpCode(202)
  @Throttle(STRICT)
  @RequireCaptcha("register")
  @Honeypot("accepted")
  // Origin ANTES del captcha: un Origin inválido no quema el token de un solo uso.
  @UseGuards(OriginGuard, CaptchaGuard)
  async register(
    @Param("slug") slug: string,
    @Body() dto: RegisterDto,
  ): Promise<Record<string, never>> {
    await this.accounts.register(slug, dto);
    return {};
  }

  @Post("verify-email")
  @HttpCode(204)
  @Throttle(STRICT)
  async verifyEmail(
    @Req() req: Request,
    @Param("slug") slug: string,
    @Body() dto: VerifyEmailDto,
  ): Promise<void> {
    this.guard(req);
    await this.accounts.verifyEmail(slug, dto.token);
  }

  @Post("password-reset/request")
  @HttpCode(202)
  @Throttle(STRICT)
  @RequireCaptcha("reset")
  @Honeypot("accepted")
  // Origin ANTES del captcha: un Origin inválido no quema el token de un solo uso.
  @UseGuards(OriginGuard, CaptchaGuard)
  async requestReset(
    @Param("slug") slug: string,
    @Body() dto: ResetRequestDto,
  ): Promise<Record<string, never>> {
    await this.accounts.requestPasswordReset(slug, dto.email);
    return {};
  }

  @Post("password-reset/confirm")
  @HttpCode(204)
  @Throttle(STRICT)
  @Honeypot("bad-request")
  async confirmReset(
    @Req() req: Request,
    @Param("slug") slug: string,
    @Body() dto: ResetConfirmDto,
  ): Promise<void> {
    this.guard(req);
    await this.accounts.confirmPasswordReset(slug, dto.token, dto.password);
  }
}
