// Verificación del `user_code` del device grant (RFC 8628 §3.3) que consume login-ui. Capa `api`.
// Pública (la persona todavía no se autenticó) pero acotada: `Origin`/`Sec-Fetch-Site` de las UIs
// propias, límite por IP (`@Throttle`) y bloqueo progresivo por IP ante códigos erróneos. Devuelve el
// `interaction_id` opaco de la interacción de login y consentimiento (nunca el `device_code`).
import { Body, Controller, HttpCode, Post, Req, Res } from "@nestjs/common";
import { Throttle } from "@nestjs/throttler";
import { IsString, MaxLength, MinLength } from "class-validator";
import type { Request, Response } from "express";
import { Public } from "../common/decorators/public.decorator";
import {
  DeviceAuthorizationService,
  type DeviceVerifyResult,
} from "../modules/device/device-authorization.service";
import { CsrfService } from "../modules/session/csrf.service";
import { STRICT } from "./strict-throttle";

export class DeviceVerifyDto {
  @IsString()
  @MinLength(1)
  @MaxLength(32)
  userCode!: string;
}

@Public()
@Controller("v1/device")
export class DeviceController {
  constructor(
    private readonly devices: DeviceAuthorizationService,
    private readonly csrf: CsrfService,
  ) {}

  @Post("verify")
  @HttpCode(200)
  @Throttle(STRICT)
  async verify(
    @Req() req: Request,
    @Res({ passthrough: true }) res: Response,
    @Body() dto: DeviceVerifyDto,
  ): Promise<DeviceVerifyResult> {
    const h = req.headers;
    this.csrf.assertOriginOnly({
      origin: typeof h.origin === "string" ? h.origin : undefined,
      secFetchSite: typeof h["sec-fetch-site"] === "string" ? h["sec-fetch-site"] : undefined,
    });
    const { interactionId, setCookie } = await this.devices.verify(dto.userCode, req.ip);
    // Binding al navegador (20d): la cookie de la interacción viaja en esta misma respuesta.
    if (setCookie !== undefined) res.append("Set-Cookie", setCookie);
    return { interactionId };
  }
}
