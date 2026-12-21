// API de segundo factor y enrolamiento de login-ui (`/v1/interactions/:id/mfa/*`). Capa `api`: solo
// HTTP; la lógica vive en `MfaFlowService`. Misma credencial y mismas protecciones que la
// interacción de login: `interaction_id` opaco (404 si no existe o venció), CSRF firmado ligado al
// id y `Origin`/`Sec-Fetch-Site` válidos, con rate limit estricto por IP. Los códigos de
// recuperación se devuelven una sola vez, al enrolar el primer factor.
import { Body, Controller, Get, HttpCode, Param, Post, Req, Res, UseGuards } from "@nestjs/common";
import { Throttle } from "@nestjs/throttler";
import {
  IsIn,
  IsObject,
  IsOptional,
  IsString,
  Matches,
  MaxLength,
  MinLength,
} from "class-validator";
import type { Request, Response } from "express";
import { Public } from "../common/decorators/public.decorator";
import { InteractionBindingGuard } from "../modules/interaction/interaction-binding.guard";
import { MfaFlowService, type MfaOutcome } from "../modules/interaction/mfa-flow.service";
import { CsrfService } from "../modules/session/csrf.service";
import { STRICT } from "./strict-throttle";

const ID_MAX = 128;
const FACTOR_ID = /^[A-Za-z0-9_-]{1,64}$/;

export class OtpSendDto {
  @Matches(FACTOR_ID)
  factorId!: string;
}

export class MfaVerifyDto {
  @IsIn(["totp", "otp", "recovery"])
  method!: "totp" | "otp" | "recovery";

  @IsString()
  @MinLength(1)
  @MaxLength(32)
  code!: string;

  @IsOptional()
  @Matches(FACTOR_ID)
  factorId?: string;
}

export class WebauthnResponseDto {
  @IsObject()
  response!: Record<string, unknown>;

  @IsOptional()
  @IsString()
  @MaxLength(50)
  label?: string;
}

export class ConfirmDto {
  @Matches(FACTOR_ID)
  factorId!: string;

  @IsString()
  @MinLength(1)
  @MaxLength(32)
  code!: string;
}

export class EnrollOtpDto {
  @IsIn(["email", "sms"])
  type!: "email" | "sms";

  @IsOptional()
  @IsString()
  @MaxLength(32)
  phone?: string;
}

const header = (v: string | string[] | undefined): string | undefined =>
  typeof v === "string" ? v : undefined;

// Binding al navegador (20d): el guard de clase corre antes que CSRF en todos los pasos de MFA.
@Public()
@Throttle(STRICT)
@UseGuards(InteractionBindingGuard)
@Controller("v1/interactions/:id/mfa")
export class MfaInteractionController {
  constructor(
    private readonly flow: MfaFlowService,
    private readonly csrf: CsrfService,
  ) {}

  private guard(req: Request, id: string): string {
    const key = id.slice(0, ID_MAX);
    this.csrf.assertRequest(
      {
        csrfToken: header(req.headers["x-csrf-token"]),
        origin: header(req.headers.origin),
        secFetchSite: header(req.headers["sec-fetch-site"]),
      },
      key,
      this.csrf.interactionOrigins(),
    );
    return key;
  }

  /** Responde con el siguiente paso y la cookie SSO (si el login se cerró). */
  private finish(res: Response, outcome: MfaOutcome): unknown {
    if (outcome.sso !== undefined) res.append("Set-Cookie", outcome.sso.setCookie);
    return {
      ...outcome.next,
      ...(outcome.recoveryCodes === undefined ? {} : { recoveryCodes: outcome.recoveryCodes }),
    };
  }

  @Get()
  state(@Param("id") id: string): unknown {
    return this.flow.state(id.slice(0, ID_MAX));
  }

  @Post("otp/send")
  @HttpCode(204)
  async sendOtp(@Req() req: Request, @Param("id") id: string, @Body() dto: OtpSendDto) {
    await this.flow.sendOtp(this.guard(req, id), dto.factorId);
  }

  @Post("verify")
  @HttpCode(200)
  async verify(
    @Req() req: Request,
    @Res({ passthrough: true }) res: Response,
    @Param("id") id: string,
    @Body() dto: MfaVerifyDto,
  ): Promise<unknown> {
    return this.finish(
      res,
      await this.flow.verify(this.guard(req, id), dto.method, dto.code, dto.factorId),
    );
  }

  @Post("webauthn/options")
  @HttpCode(200)
  webauthnOptions(@Req() req: Request, @Param("id") id: string): Promise<unknown> {
    return this.flow.webauthnOptions(this.guard(req, id));
  }

  @Post("webauthn/verify")
  @HttpCode(200)
  async webauthnVerify(
    @Req() req: Request,
    @Res({ passthrough: true }) res: Response,
    @Param("id") id: string,
    @Body() dto: WebauthnResponseDto,
  ): Promise<unknown> {
    return this.finish(res, await this.flow.webauthnVerify(this.guard(req, id), dto.response));
  }

  @Post("enroll/totp")
  @HttpCode(200)
  enrollTotp(@Req() req: Request, @Param("id") id: string): Promise<unknown> {
    return this.flow.enrollTotp(this.guard(req, id));
  }

  @Post("enroll/totp/confirm")
  @HttpCode(200)
  async confirmTotp(
    @Req() req: Request,
    @Res({ passthrough: true }) res: Response,
    @Param("id") id: string,
    @Body() dto: ConfirmDto,
  ): Promise<unknown> {
    return this.finish(
      res,
      await this.flow.confirmTotp(this.guard(req, id), dto.factorId, dto.code),
    );
  }

  @Post("enroll/otp")
  @HttpCode(200)
  enrollOtp(
    @Req() req: Request,
    @Param("id") id: string,
    @Body() dto: EnrollOtpDto,
  ): Promise<unknown> {
    return this.flow.enrollOtp(this.guard(req, id), dto.type, dto.phone);
  }

  @Post("enroll/otp/confirm")
  @HttpCode(200)
  async confirmOtp(
    @Req() req: Request,
    @Res({ passthrough: true }) res: Response,
    @Param("id") id: string,
    @Body() dto: ConfirmDto,
  ): Promise<unknown> {
    return this.finish(
      res,
      await this.flow.confirmOtp(this.guard(req, id), dto.factorId, dto.code),
    );
  }

  @Post("enroll/webauthn/options")
  @HttpCode(200)
  enrollWebauthnOptions(@Req() req: Request, @Param("id") id: string): Promise<unknown> {
    return this.flow.enrollWebauthnOptions(this.guard(req, id));
  }

  @Post("enroll/webauthn/verify")
  @HttpCode(200)
  async enrollWebauthnVerify(
    @Req() req: Request,
    @Res({ passthrough: true }) res: Response,
    @Param("id") id: string,
    @Body() dto: WebauthnResponseDto,
  ): Promise<unknown> {
    return this.finish(
      res,
      await this.flow.enrollWebauthnVerify(this.guard(req, id), dto.response, dto.label),
    );
  }
}
