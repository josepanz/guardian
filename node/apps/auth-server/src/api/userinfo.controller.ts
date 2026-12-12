// `/userinfo` (OIDC Core §5.3): GET y POST con access token. Capa `api`: traduce HTTP.
import { Controller, Get, HttpCode, Post, Req } from "@nestjs/common";
import type { Request } from "express";
import { Public } from "../common/decorators/public.decorator";
import { UserinfoService } from "../modules/oauth/userinfo.service";

@Public()
@Controller("userinfo")
export class UserinfoController {
  constructor(private readonly userinfo: UserinfoService) {}

  private run(req: Request): Promise<Record<string, unknown>> {
    const h = req.headers;
    return this.userinfo.get({
      method: req.method,
      authorization: typeof h.authorization === "string" ? h.authorization : undefined,
      dpopHeader: h.dpop,
      cookieHeader: typeof h.cookie === "string" ? h.cookie : undefined,
    });
  }

  @Get()
  get(@Req() req: Request): Promise<Record<string, unknown>> {
    return this.run(req);
  }

  @Post()
  @HttpCode(200)
  post(@Req() req: Request): Promise<Record<string, unknown>> {
    return this.run(req);
  }
}
