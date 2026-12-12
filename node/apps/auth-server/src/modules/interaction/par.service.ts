// Pushed Authorization Requests (RFC 9126). Patrón: servicio sobre el validador de autorización —
// el cliente (autenticado) envía los parámetros por canal directo y recibe un `request_uri` de
// un solo uso y vida corta; los parámetros no viajan por el navegador. Se guarda solo el HMAC del
// `request_uri`; el consumo es atómico (`updateMany where usedAt is null`).
import { Inject, Injectable } from "@nestjs/common";
import type { Client } from "@prisma/client";
import { OAuthError } from "../../common/oauth/oauth-error";
import { APP_CONFIG, type AppConfig } from "../../core/config";
import { ClockService } from "../../core/crypto/clock.service";
import { PrismaService } from "../../core/prisma/prisma.service";
import { OpaqueTokenService } from "../oauth/opaque-token.service";
import type { OAuthParams } from "../oauth/params";
import {
  AuthorizeRedirectError,
  AuthorizeRequestService,
  readAuthorizeParams,
  type AuthorizeParams,
} from "./authorize-request.service";

export const REQUEST_URI_PREFIX = "urn:ietf:params:oauth:request_uri:";

@Injectable()
export class ParService {
  constructor(
    @Inject(APP_CONFIG) private readonly config: AppConfig,
    private readonly prisma: PrismaService,
    private readonly clock: ClockService,
    private readonly opaque: OpaqueTokenService,
    private readonly validator: AuthorizeRequestService,
  ) {}

  async push(
    client: Client,
    params: OAuthParams,
  ): Promise<{ requestUri: string; expiresIn: number }> {
    if (params.has("request_uri") || params.has("request")) {
      throw new OAuthError("invalid_request", { reason: "PAR_NESTED_REQUEST" });
    }
    let validated: AuthorizeParams;
    try {
      validated = this.validator.validate(client, params);
    } catch (e) {
      if (e instanceof AuthorizeRedirectError) {
        throw new OAuthError(e.code === "invalid_scope" ? "invalid_scope" : "invalid_request", {
          reason: `PAR_${e.code}`,
        });
      }
      throw e;
    }
    const id = this.opaque.generate();
    const { hash } = this.opaque.hashForStorage("par", id);
    const ttl = this.config.oauth.parTtlSeconds;
    await this.prisma.parRequest.create({
      data: {
        tenantId: client.tenantId,
        clientId: client.id,
        requestUriHash: hash,
        params: { ...validated },
        expiresAt: new Date(this.clock.nowDate().getTime() + ttl * 1000),
      },
    });
    return { requestUri: `${REQUEST_URI_PREFIX}${id}`, expiresIn: ttl };
  }

  /** Canjea un `request_uri` (una sola vez) y devuelve los parámetros ya validados. */
  async consume(client: Client, requestUri: string): Promise<AuthorizeParams> {
    const bad = (): never => {
      throw new OAuthError("invalid_request", { reason: "REQUEST_URI_INVALID" });
    };
    if (!requestUri.startsWith(REQUEST_URI_PREFIX)) return bad();
    const hashes = this.opaque
      .candidates("par", requestUri.slice(REQUEST_URI_PREFIX.length))
      .map((c) => c.hash);
    const row = await this.prisma.parRequest.findFirst({
      where: { requestUriHash: { in: hashes }, clientId: client.id },
    });
    if (row === null || row.expiresAt.getTime() <= this.clock.nowDate().getTime()) return bad();
    const claimed = await this.prisma.parRequest.updateMany({
      where: { id: row.id, usedAt: null },
      data: { usedAt: this.clock.nowDate() },
    });
    if (claimed.count === 0) return bad();
    return readAuthorizeParams(row.params);
  }
}
