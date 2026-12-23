// Autoservicio de cuenta (`/v1/me`, "Mi cuenta" de login-ui). Capa `api`: solo HTTP; la lógica vive
// en `SelfServiceService`. Todas las rutas son `@SelfService()`: el guard global autentica al usuario
// (audiencia propia, cookie BFF con CSRF + Origin) y la ruta actúa SIEMPRE sobre ese usuario; no hay
// `:userId`, así que no existe un id ajeno que adivinar. Rate limit estricto en las mutaciones.
import { Body, Controller, Delete, Get, HttpCode, Param, Patch, Post, Res } from "@nestjs/common";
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
import type { Response } from "express";
import { CurrentUser, type SelfPrincipal } from "../common/auth/self-principal";
import { SelfService } from "../common/decorators/self-service.decorator";
import { AuthorizationService } from "../modules/authz/authorization.service";
import { SessionCookiesService } from "../modules/session/session-cookies.service";
import {
  SelfServiceService,
  type EnrolledResult,
  type MeView,
  type SessionView,
} from "../modules/users/self-service.service";
import { type MyLegalView } from "../modules/legal/legal.service";
import { STRICT } from "./strict-throttle";

const ID = /^[A-Za-z0-9_-]{1,64}$/;

export class MeConfirmDto {
  @Matches(ID)
  factorId!: string;

  @IsString()
  @MinLength(1)
  @MaxLength(32)
  code!: string;
}

export class MeOtpDto {
  @IsIn(["email", "sms"])
  type!: "email" | "sms";

  @IsOptional()
  @IsString()
  @MaxLength(32)
  phone?: string;
}

export class MeWebauthnDto {
  @IsObject()
  response!: Record<string, unknown>;

  @IsOptional()
  @IsString()
  @MaxLength(50)
  label?: string;
}

export class MeProfileDto {
  /** Validación fina (caracteres, normalización) en `normalizeDisplayName`; acá solo la forma. */
  @IsString()
  @MinLength(1)
  @MaxLength(400)
  displayName!: string;
}

export class MeAttributesDto {
  /** Parche de atributos `editableBy: self`; `null` en un campo lo borra. La forma fina la valida el servicio. */
  @IsObject()
  attributes!: Record<string, unknown>;
}

export class MePasswordDto {
  @IsString()
  @MinLength(1)
  @MaxLength(512)
  currentPassword!: string;

  @IsString()
  @MinLength(1)
  @MaxLength(512)
  newPassword!: string;
}

@SelfService()
@Controller("v1/me")
export class MeController {
  constructor(
    private readonly self: SelfServiceService,
    private readonly authz: AuthorizationService,
    private readonly cookies: SessionCookiesService,
  ) {}

  @Get()
  async me(@CurrentUser() p: SelfPrincipal): Promise<MeView> {
    const permissions = await this.authz.grantedKeys(p.userId, p.tenantId, {
      tenantPublicId: p.tenantPublicId,
      subjectPublicId: p.userPublicId,
      ip: p.ip,
    });
    return this.self.profile(p, [...new Set(permissions)].sort());
  }

  /** Versiones de términos que la persona aceptó y cuándo, y lo que todavía le falta aceptar. */
  @Get("legal")
  legal(@CurrentUser() p: SelfPrincipal): Promise<MyLegalView> {
    return this.self.legal(p);
  }

  /** Edita el nombre para mostrar. El email no se edita desde el autoservicio. */
  @Patch()
  @Throttle(STRICT)
  updateProfile(
    @CurrentUser() p: SelfPrincipal,
    @Body() dto: MeProfileDto,
  ): Promise<{ displayName: string }> {
    return this.self.updateProfile(p, dto.displayName);
  }

  /** Edita los atributos extensibles que el tenant dejó `editableBy: self` (oleada 22). */
  @Patch("attributes")
  @Throttle(STRICT)
  updateAttributes(@CurrentUser() p: SelfPrincipal, @Body() dto: MeAttributesDto) {
    return this.self.updateAttributes(p, dto.attributes);
  }

  // ------------------------------------------------------------------ factores

  @Post("factors/totp")
  @HttpCode(200)
  @Throttle(STRICT)
  beginTotp(@CurrentUser() p: SelfPrincipal): Promise<unknown> {
    return this.self.beginTotp(p);
  }

  @Post("factors/totp/confirm")
  @HttpCode(200)
  @Throttle(STRICT)
  confirmTotp(@CurrentUser() p: SelfPrincipal, @Body() dto: MeConfirmDto): Promise<EnrolledResult> {
    return this.self.confirmTotp(p, dto.factorId, dto.code);
  }

  @Post("factors/otp")
  @HttpCode(200)
  @Throttle(STRICT)
  beginOtp(@CurrentUser() p: SelfPrincipal, @Body() dto: MeOtpDto): Promise<unknown> {
    return this.self.beginOtp(p, dto.type, dto.phone);
  }

  @Post("factors/otp/confirm")
  @HttpCode(200)
  @Throttle(STRICT)
  confirmOtp(@CurrentUser() p: SelfPrincipal, @Body() dto: MeConfirmDto): Promise<EnrolledResult> {
    return this.self.confirmOtp(p, dto.factorId, dto.code);
  }

  @Post("factors/webauthn/options")
  @HttpCode(200)
  @Throttle(STRICT)
  webauthnOptions(@CurrentUser() p: SelfPrincipal): Promise<unknown> {
    return this.self.webauthnOptions(p);
  }

  @Post("factors/webauthn/verify")
  @HttpCode(200)
  @Throttle(STRICT)
  webauthnVerify(
    @CurrentUser() p: SelfPrincipal,
    @Body() dto: MeWebauthnDto,
  ): Promise<EnrolledResult> {
    return this.self.webauthnVerify(p, dto.response, dto.label);
  }

  @Delete("factors/:factorId")
  @HttpCode(204)
  @Throttle(STRICT)
  removeFactor(
    @CurrentUser() p: SelfPrincipal,
    @Param("factorId") factorId: string,
  ): Promise<void> {
    return this.self.removeFactor(p, factorId.slice(0, 64));
  }

  @Post("recovery-codes")
  @HttpCode(200)
  @Throttle(STRICT)
  regenerateRecovery(
    @CurrentUser() p: SelfPrincipal,
  ): Promise<{ recoveryCodes: readonly string[] }> {
    return this.self.regenerateRecovery(p);
  }

  // ------------------------------------------------------------------ sesiones

  @Get("sessions")
  async sessions(@CurrentUser() p: SelfPrincipal): Promise<{ items: readonly SessionView[] }> {
    return { items: await this.self.listSessions(p) };
  }

  @Post("sessions/revoke-others")
  @HttpCode(200)
  @Throttle(STRICT)
  revokeOthers(@CurrentUser() p: SelfPrincipal): Promise<{ revoked: number }> {
    return this.self.revokeOtherSessions(p);
  }

  @Delete("sessions/:sessionId")
  @HttpCode(204)
  @Throttle(STRICT)
  async revokeSession(
    @CurrentUser() p: SelfPrincipal,
    @Param("sessionId") sessionId: string,
    @Res({ passthrough: true }) res: Response,
  ): Promise<void> {
    const wasCurrent = await this.self.revokeSession(p, sessionId.slice(0, 64));
    if (wasCurrent) this.cookies.clear(res);
  }

  // ------------------------------------------------------------------ contraseña

  @Post("password")
  @HttpCode(204)
  @Throttle(STRICT)
  changePassword(@CurrentUser() p: SelfPrincipal, @Body() dto: MePasswordDto): Promise<void> {
    return this.self.changePassword(p, dto.currentPassword, dto.newPassword);
  }
}
