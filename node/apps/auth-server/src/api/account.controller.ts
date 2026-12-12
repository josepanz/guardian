// Registro, verificación de email y reset de contraseña de la fuente `internal` (pantallas de
// login-ui). Capa `api`: solo HTTP; la lógica vive en modules/users. Todas son @Public (no hay
// sesión) pero exigen `Origin`/`Sec-Fetch-Site` válidos y tienen rate limit propio, más estricto
// que el global. Las respuestas son idénticas exista o no la cuenta (anti-enumeración).
import {
  Body,
  Controller,
  type ExecutionContext,
  HttpCode,
  Param,
  Post,
  Req,
} from "@nestjs/common";
import { Throttle } from "@nestjs/throttler";
import { IsEmail, IsOptional, IsString, MaxLength, MinLength } from "class-validator";
import type { Request } from "express";
import { FORM_LIMIT_SETTING } from "../bootstrap/configure-app";
import { Public } from "../common/decorators/public.decorator";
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

/** Límite por minuto desde `FORM_THROTTLE_LIMIT` (guardado en la app Express por `configureApp`). */
const STRICT = {
  default: {
    ttl: 60_000,
    limit: (ctx: ExecutionContext): number => {
      const value: unknown = ctx.switchToHttp().getRequest<Request>().app.get(FORM_LIMIT_SETTING);
      return typeof value === "number" ? value : 10;
    },
  },
};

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

  @Post("register")
  @HttpCode(202)
  @Throttle(STRICT)
  async register(
    @Req() req: Request,
    @Param("slug") slug: string,
    @Body() dto: RegisterDto,
  ): Promise<Record<string, never>> {
    this.guard(req);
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
  async requestReset(
    @Req() req: Request,
    @Param("slug") slug: string,
    @Body() dto: ResetRequestDto,
  ): Promise<Record<string, never>> {
    this.guard(req);
    await this.accounts.requestPasswordReset(slug, dto.email);
    return {};
  }

  @Post("password-reset/confirm")
  @HttpCode(204)
  @Throttle(STRICT)
  async confirmReset(
    @Req() req: Request,
    @Param("slug") slug: string,
    @Body() dto: ResetConfirmDto,
  ): Promise<void> {
    this.guard(req);
    await this.accounts.confirmPasswordReset(slug, dto.token, dto.password);
  }
}
