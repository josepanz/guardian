// API de login nativo sin navegador (`/v1/native/login/*`, oleada 20b). Capa `api`: solo HTTP; la
// lógica vive en `modules/native-login`. SIN cookies: la credencial es el `flow_id` (opaco, ligado a
// un `client_id`), de modo que no hay sesión de navegador que un tercero pueda usar para hacer
// peticiones en nombre de la persona (CSRF no aplica) ni CORS que configurar (son apps, no páginas).
// El resultado final es un authorization code atado a PKCE que la app canjea en `POST /oauth2/token`:
// nunca se emiten tokens acá y NO existe el grant `password`.
import { Body, Controller, HttpCode, Param, Post, Req, UseGuards } from "@nestjs/common";
import { Throttle } from "@nestjs/throttler";
import {
  ArrayMaxSize,
  IsArray,
  IsIn,
  IsInt,
  IsObject,
  IsOptional,
  IsString,
  Matches,
  MaxLength,
  Min,
  MinLength,
  ValidateNested,
} from "class-validator";
import { Type } from "class-transformer";
import type { Request } from "express";
import { Public } from "../common/decorators/public.decorator";
import { NativeLoginError } from "../common/http/native-login.error";
import { CaptchaGuard, RequireCaptcha } from "../modules/captcha/captcha.guard";
import { NativeFederationService } from "../modules/native-login/native-federation.service";
import { NativeLoginService, type NativeStep } from "../modules/native-login/native-login.service";
import { STRICT } from "./strict-throttle";

const ATTESTATION_HEADER = "Guardian-App-Attestation";
const FACTOR_ID = /^[A-Za-z0-9_-]{1,64}$/;

class ClientBound {
  @IsString()
  @MinLength(1)
  @MaxLength(255)
  client_id!: string;
}

export class NativeStartDto extends ClientBound {
  @IsString()
  @MinLength(1)
  @MaxLength(2048)
  redirect_uri!: string;

  @IsOptional()
  @IsString()
  @MaxLength(1024)
  scope?: string;

  @IsString()
  @MinLength(43)
  @MaxLength(128)
  code_challenge!: string;

  /** Solo `S256`: sin valor o con `plain` es `invalid_request`. */
  @IsString()
  @MaxLength(16)
  code_challenge_method!: string;

  @IsOptional()
  @IsString()
  @MaxLength(512)
  state?: string;

  @IsOptional()
  @IsString()
  @MaxLength(512)
  nonce?: string;

  /** Aceptado por compatibilidad con `/authorize`; el servidor no lo usa (no hay pantallas). */
  @IsOptional()
  @IsString()
  @MaxLength(256)
  ui_locales?: string;

  @IsOptional()
  @IsString()
  @MaxLength(256)
  acr_values?: string;

  @IsOptional()
  @IsString()
  @MaxLength(64)
  prompt?: string;
}

/** Prueba de atestación de app (oleada 20c): también puede ir en la cabecera `Guardian-App-Attestation`. */
class AttestedBound extends ClientBound {
  @IsOptional()
  @IsObject()
  attestation?: Record<string, unknown>;
}

export class NativePasswordDto extends AttestedBound {
  @IsString()
  @MinLength(1)
  @MaxLength(254)
  username!: string;

  /** `MAX_PASSWORD_LENGTH` (128), igual que la pantalla de login. */
  @IsString()
  @MinLength(1)
  @MaxLength(128)
  password!: string;
}

export class NativeMfaDto extends ClientBound {
  @IsIn(["send_otp", "verify"])
  action!: "send_otp" | "verify";

  @IsOptional()
  @IsIn(["totp", "otp", "recovery"])
  method?: "totp" | "otp" | "recovery";

  @IsOptional()
  @IsString()
  @MinLength(1)
  @MaxLength(32)
  code?: string;

  @IsOptional()
  @Matches(FACTOR_ID)
  factor_id?: string;
}

class AcceptedDocument {
  @IsString()
  @MinLength(1)
  @MaxLength(64)
  id!: string;

  @IsInt()
  @Min(1)
  version!: number;
}

export class NativeTermsDto extends ClientBound {
  @IsArray()
  @ArrayMaxSize(10)
  @ValidateNested({ each: true })
  @Type(() => AcceptedDocument)
  accept!: AcceptedDocument[];
}

export class NativeFederatedDto extends AttestedBound {
  @IsString()
  @MinLength(1)
  @MaxLength(64)
  source!: string;

  @IsString()
  @MinLength(20)
  @MaxLength(8192)
  id_token!: string;

  @IsOptional()
  @IsString()
  @MaxLength(512)
  nonce?: string;

  /** Solo Apple y solo en el primer login. NO verificado: únicamente completa un nombre vacío. */
  @IsOptional()
  @IsObject()
  user?: Record<string, unknown>;
}

@Public()
@Throttle(STRICT)
@Controller("v1/native/login")
export class NativeLoginController {
  constructor(
    private readonly login: NativeLoginService,
    private readonly federated: NativeFederationService,
  ) {}

  @Post("start")
  @HttpCode(200)
  start(@Body() dto: NativeStartDto): Promise<unknown> {
    return this.login.start({
      clientId: dto.client_id,
      redirectUri: dto.redirect_uri,
      scope: dto.scope,
      codeChallenge: dto.code_challenge,
      codeChallengeMethod: dto.code_challenge_method,
      state: dto.state,
      nonce: dto.nonce,
      acrValues: dto.acr_values,
      prompt: dto.prompt,
    });
  }

  // El guard resuelve el tenant por el parámetro `:id` (el flow_id es el id de la interacción).
  @Post(":id/password")
  @HttpCode(200)
  @RequireCaptcha("login")
  @UseGuards(CaptchaGuard)
  password(
    @Req() req: Request,
    @Param("id") id: string,
    @Body() dto: NativePasswordDto,
  ): Promise<NativeStep> {
    return this.login.password(
      id,
      dto.client_id,
      dto.username,
      dto.password,
      req.ip,
      dto.attestation ?? req.header(ATTESTATION_HEADER),
    );
  }

  /** `send_otp` envía el código por email/SMS; `verify` comprueba un código (totp, otp o recovery). */
  @Post(":id/mfa")
  @HttpCode(200)
  async mfa(@Param("id") id: string, @Body() dto: NativeMfaDto): Promise<unknown> {
    if (dto.action === "send_otp") {
      if (dto.factor_id === undefined) throw new NativeLoginError("invalid_request", 400, "FACTOR");
      await this.login.mfaSend(id, dto.client_id, dto.factor_id);
      return { sent: true };
    }
    if (dto.method === undefined || dto.code === undefined) {
      throw new NativeLoginError("invalid_request", 400, "CODE");
    }
    return this.login.mfaVerify(id, dto.client_id, dto.method, dto.code, dto.factor_id);
  }

  @Post(":id/terms")
  @HttpCode(200)
  terms(@Param("id") id: string, @Body() dto: NativeTermsDto): Promise<NativeStep> {
    return this.login.acceptTerms(id, dto.client_id, dto.accept);
  }

  @Post(":id/terms/decline")
  @HttpCode(200)
  declineTerms(@Param("id") id: string, @Body() dto: ClientBound): Promise<never> {
    return this.login.declineTerms(id, dto.client_id);
  }

  @Post(":id/federated")
  @HttpCode(200)
  loginFederated(
    @Req() req: Request,
    @Param("id") id: string,
    @Body() dto: NativeFederatedDto,
  ): Promise<NativeStep> {
    return this.federated.login(id, {
      clientId: dto.client_id,
      sourceId: dto.source,
      idToken: dto.id_token,
      nonce: dto.nonce,
      user: dto.user,
      attestation: dto.attestation ?? req.header(ATTESTATION_HEADER),
    });
  }
}
