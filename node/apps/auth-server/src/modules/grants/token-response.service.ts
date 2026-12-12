// Serialización de la respuesta del endpoint de token. Patrón: adapter de salida — en modo
// normal los tokens van en el cuerpo (RFC 6749 §5.1); en modo BFF (`cookieSession`) van SOLO en
// cookies HttpOnly (`__Host-gdn_at`, `__Secure-gdn_rt`) y el cuerpo trae un `csrf_token` ligado
// a la sesión, de modo que ningún token pasa por JavaScript. CORS: solo el origen registrado
// del cliente (nunca reflejado ni `*`).
import { Injectable } from "@nestjs/common";
import type { Client } from "@prisma/client";
import { corsHeaders } from "@josepanz/guardian-core";
import type { Request, Response } from "express";
import { CsrfService } from "../session/csrf.service";
import { SessionCookiesService } from "../session/session-cookies.service";
import type { TokenResult } from "./grant";

@Injectable()
export class TokenResponseService {
  constructor(
    private readonly cookies: SessionCookiesService,
    private readonly csrf: CsrfService,
  ) {}

  write(req: Request, res: Response, client: Client, r: TokenResult): void {
    res.setHeader("Cache-Control", "no-store");
    res.setHeader("Pragma", "no-cache");
    const origin = req.headers.origin;
    if (typeof origin === "string" && client.allowedOrigins.length > 0) {
      for (const [k, v] of Object.entries(corsHeaders(origin, client.allowedOrigins))) {
        res.setHeader(k, v);
      }
    }
    if (client.cookieSession) {
      this.cookies.set(res, {
        accessToken: r.accessToken,
        accessMaxAge: r.expiresIn,
        ...(r.refreshToken === undefined
          ? {}
          : { refreshToken: r.refreshToken, refreshMaxAge: r.refreshExpiresIn ?? 0 }),
      });
      res.status(200).json({
        token_type: r.tokenType,
        expires_in: r.expiresIn,
        scope: r.scope,
        ...(r.sid === undefined ? {} : { csrf_token: this.csrf.issue(r.sid) }),
      });
      return;
    }
    res.status(200).json({
      access_token: r.accessToken,
      token_type: r.tokenType,
      expires_in: r.expiresIn,
      scope: r.scope,
      ...(r.refreshToken === undefined ? {} : { refresh_token: r.refreshToken }),
      ...(r.idToken === undefined ? {} : { id_token: r.idToken }),
      ...(r.issuedTokenType === undefined ? {} : { issued_token_type: r.issuedTokenType }),
    });
  }
}
