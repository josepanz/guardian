// Login BFF de las UIs propias (`/v1/bff/login` y `/v1/bff/callback`). Capa `api`: solo HTTP; la
// lógica (PKCE, state, canje del código) vive en `BffLoginService`. Son navegaciones de primer nivel
// (GET), así que no llevan CSRF: el `state` ligado a la cookie HttpOnly del navegador cumple ese rol.
import { Controller, Get, Query, Req, Res } from "@nestjs/common";
import { Throttle } from "@nestjs/throttler";
import type { Request, Response } from "express";
import { Public } from "../common/decorators/public.decorator";
import { parseCookies } from "../common/http/cookies";
import {
  BFF_CLEAR_COOKIE,
  BFF_COOKIE,
  BffLoginService,
} from "../modules/session/bff-login.service";
import { OAuthParams } from "../modules/oauth/params";
import { SessionCookiesService } from "../modules/session/session-cookies.service";
import { STRICT } from "./strict-throttle";

@Public()
@Throttle(STRICT)
@Controller("v1/bff")
export class BffController {
  constructor(
    private readonly bff: BffLoginService,
    private readonly cookies: SessionCookiesService,
  ) {}

  @Get("login")
  async login(@Req() req: Request, @Query() query: unknown, @Res() res: Response): Promise<void> {
    const started = await this.bff.start(OAuthParams.from(query), req.get("host"));
    res.append("Set-Cookie", started.setCookie);
    res.redirect(302, started.location);
  }

  @Get("callback")
  async callback(
    @Req() req: Request,
    @Query() query: unknown,
    @Res() res: Response,
  ): Promise<void> {
    const cookie = parseCookies(req.headers.cookie)[BFF_COOKIE];
    const done = await this.bff.complete(OAuthParams.from(query), cookie, req.ip);
    res.append("Set-Cookie", BFF_CLEAR_COOKIE);
    if (done.ok) {
      const t = done.tokens;
      this.cookies.set(res, {
        accessToken: t.accessToken,
        accessMaxAge: t.expiresIn,
        ...(t.refreshToken === undefined
          ? {}
          : { refreshToken: t.refreshToken, refreshMaxAge: t.refreshExpiresIn ?? 0 }),
      });
    }
    res.redirect(302, done.location);
  }
}
