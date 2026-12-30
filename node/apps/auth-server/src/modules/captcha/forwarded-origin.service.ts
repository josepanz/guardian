// Origen del cliente final informado por un backend (BFF) que llama en su nombre. Patrón: política de
// confianza explícita — las cabeceras `x-guardian-client-ip` y `x-guardian-client-user-agent` se creen
// SOLO si la misma request trae la credencial de un API Client (cualquier modo) con el scope
// `captcha:forward-client-origin`, y solo para sitios de su tenant (lo comprueba quien llama). Sin
// credencial válida se ignoran en silencio: la request sigue como si no vinieran. No depende de
// TRUSTED_PROXIES (que sigue decidiendo `req.ip`).
import { HttpException, Injectable } from "@nestjs/common";
import type { ClientAuthRequest } from "../../common/auth/client-principal";
import { ClientAuthenticator } from "../api-clients/client-authenticator.service";
import { scopeCovers } from "../api-clients/scopes";
import { normalizeIp, storableUserAgent } from "./client-ip";

export const CLIENT_IP_HEADER = "x-guardian-client-ip";
export const CLIENT_UA_HEADER = "x-guardian-client-user-agent";
export const FORWARD_ORIGIN_SCOPE = "captcha:forward-client-origin";

export interface ForwardedOrigin {
  /** Tenant del API Client que informa. */
  readonly tenantId: string;
  readonly ip: string | undefined;
  readonly userAgent: string | undefined;
}

const text = (v: string | string[] | undefined): string | undefined =>
  typeof v === "string" && v !== "" ? v : undefined;

@Injectable()
export class ForwardedOriginService {
  constructor(private readonly clients: ClientAuthenticator) {}

  async resolve(req: ClientAuthRequest): Promise<ForwardedOrigin | undefined> {
    const rawIp = text(req.headers[CLIENT_IP_HEADER]);
    const rawUa = text(req.headers[CLIENT_UA_HEADER]);
    if (rawIp === undefined && rawUa === undefined) return undefined;
    if (req.headers.authorization === undefined && req.headers["x-api-key"] === undefined) {
      return undefined;
    }
    // `normalizeIp` valida con `net.isIPv4/isIPv6`: un valor que no es una IP se descarta.
    const ip = rawIp === undefined ? undefined : normalizeIp(rawIp);
    const userAgent = storableUserAgent(rawUa);
    try {
      const principal = await this.clients.authenticate(req, {});
      if (!scopeCovers(principal.scopes, FORWARD_ORIGIN_SCOPE)) return undefined;
      return { tenantId: principal.tenantId, ip, userAgent };
    } catch (e) {
      // Credencial rechazada (401/403/429) o verificación no disponible: no se confía.
      if (e instanceof HttpException) return undefined;
      throw e;
    }
  }
}
