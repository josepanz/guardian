// JWKS pública. El max-age sale de la configuración: los verificadores que no encuentran un `kid`
// vuelven a pedirla, así que una rotación se propaga sin esperar a que venza la caché.
import { Controller, Get, Inject, Res } from "@nestjs/common";
import type { Response } from "express";
import { Public } from "../common/decorators/public.decorator";
import { APP_CONFIG, type AppConfig } from "../core/config";
import { SigningKeysService } from "../modules/signing-keys/signing-keys.service";

@Public()
@Controller(".well-known")
export class JwksController {
  constructor(
    private readonly signingKeys: SigningKeysService,
    @Inject(APP_CONFIG) private readonly config: AppConfig,
  ) {}

  @Get("jwks.json")
  async jwks(@Res({ passthrough: true }) res: Response): Promise<unknown> {
    res.setHeader(
      "Cache-Control",
      `public, max-age=${String(this.config.signing.jwksCacheSeconds)}`,
    );
    return this.signingKeys.getJwks();
  }
}
