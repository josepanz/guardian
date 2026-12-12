// Endpoints públicos de discovery. Capa `api`: solo traduce HTTP; la lógica está en modules/.
import { Controller, Get, Header } from "@nestjs/common";
import { Public } from "../common/decorators/public.decorator";
import { DiscoveryService } from "../modules/discovery/discovery.service";

@Public()
@Controller(".well-known")
export class DiscoveryController {
  constructor(private readonly discovery: DiscoveryService) {}

  @Get("openid-configuration")
  @Header("Cache-Control", "public, max-age=300")
  openid(): Promise<unknown> {
    return this.discovery.openidConfiguration();
  }

  @Get("oauth-authorization-server")
  @Header("Cache-Control", "public, max-age=300")
  oauth(): unknown {
    return this.discovery.oauthAuthorizationServer();
  }
}
