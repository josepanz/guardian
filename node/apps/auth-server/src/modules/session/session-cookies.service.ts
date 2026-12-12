// Cookies de la sesión BFF (TOKENS §3): `__Host-gdn_at` (acceso, Path=/) y `__Secure-gdn_rt`
// (refresh, Path=/oauth2/token). Patrón: adapter sobre `serializeCookie` del core — los atributos
// (Secure, HttpOnly, SameSite) los fija el core; acá solo se elige SameSite desde la configuración.
import { Inject, Injectable } from "@nestjs/common";
import { serializeCookie } from "@josepanz/guardian-core";
import type { Response } from "express";
import { parseCookies } from "../../common/http/cookies";
import { clearSsoCookie } from "../../common/http/sso-cookie";
import { APP_CONFIG, type AppConfig } from "../../core/config";

export const ACCESS_COOKIE = "__Host-gdn_at";
export const REFRESH_COOKIE = "__Secure-gdn_rt";

@Injectable()
export class SessionCookiesService {
  constructor(@Inject(APP_CONFIG) private readonly config: AppConfig) {}

  set(
    res: Response,
    tokens: {
      accessToken: string;
      accessMaxAge: number;
      refreshToken?: string;
      refreshMaxAge?: number;
    },
  ): void {
    const sameSite = this.config.oauth.cookieSameSite;
    res.append(
      "Set-Cookie",
      serializeCookie({
        kind: "access",
        value: tokens.accessToken,
        maxAge: tokens.accessMaxAge,
        sameSite,
      }),
    );
    if (tokens.refreshToken !== undefined && tokens.refreshMaxAge !== undefined) {
      res.append(
        "Set-Cookie",
        serializeCookie({
          kind: "refresh",
          value: tokens.refreshToken,
          maxAge: tokens.refreshMaxAge,
          sameSite,
        }),
      );
    }
  }

  clear(res: Response): void {
    const sameSite = this.config.oauth.cookieSameSite;
    res.append("Set-Cookie", serializeCookie({ kind: "access", value: "", maxAge: 0, sameSite }));
    res.append("Set-Cookie", serializeCookie({ kind: "refresh", value: "", maxAge: 0, sameSite }));
    res.append("Set-Cookie", clearSsoCookie());
  }

  read(cookieHeader: string | undefined): { access?: string; refresh?: string } {
    const cookies = parseCookies(cookieHeader);
    const access = cookies[ACCESS_COOKIE];
    const refresh = cookies[REFRESH_COOKIE];
    return {
      ...(access === undefined || access === "" ? {} : { access }),
      ...(refresh === undefined || refresh === "" ? {} : { refresh }),
    };
  }
}
