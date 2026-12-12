// Login BFF de las UIs propias (admin-console y "Mi cuenta"). Patrón: backend-for-frontend dentro del
// auth-server — el SPA NUNCA toca código, verificador PKCE ni tokens:
//   1. `start` genera `state` y verificador PKCE, los guarda en una cookie HttpOnly de vida corta
//      (`__Host-gdn_bff`, SameSite=Lax porque el callback llega por navegación de otro sitio) y
//      redirige a `/oauth2/authorize` (S256);
//   2. `complete` exige que `state` coincida con la cookie, canjea el código en el servidor y
//      entrega los tokens SOLO como cookies HttpOnly (`__Host-gdn_at`, `__Secure-gdn_rt`).
// Solo sirve a clientes públicos con `cookieSession`, `authorization_code` y un `redirect_uri`
// registrado con path `/v1/bff/callback` en el host de la request. `return_to` es un path relativo.
import { timingSafeEqual } from "node:crypto";
import { Inject, Injectable } from "@nestjs/common";
import { pkceS256Challenge, randomToken } from "@josepanz/guardian-core";
import { OAuthError } from "../../common/oauth/oauth-error";
import { APP_CONFIG, type AppConfig } from "../../core/config";
import { ClockService } from "../../core/crypto/clock.service";
import { PrismaService } from "../../core/prisma/prisma.service";
import type { TokenResult } from "../grants/grant";
import { TokenEndpointService } from "../grants/token-endpoint.service";
import { OAuthParams } from "../oauth/params";

export const BFF_COOKIE = "__Host-gdn_bff";
export const BFF_CALLBACK_PATH = "/v1/bff/callback";
const TTL_SECONDS = 600;
const RETURN_TO = /^\/(?!\/)[A-Za-z0-9._~!$&'()*+,;=:@%/?-]{0,511}$/;
const ACR_VALUES = /^[A-Za-z0-9:._ -]{1,256}$/;
const MAX_AGE = /^[0-9]{1,6}$/;
const COOKIE_VALUE = /^[A-Za-z0-9_-]{1,2048}$/;

interface Pending {
  /** state */
  readonly s: string;
  /** verificador PKCE */
  readonly v: string;
  /** client_id */
  readonly c: string;
  /** return_to */
  readonly r: string;
  /** redirect_uri usado en authorize */
  readonly u: string;
  /** vencimiento (ms epoch) */
  readonly e: number;
}

function isPending(v: unknown): v is Pending {
  if (typeof v !== "object" || v === null) return false;
  const o = v as Record<string, unknown>;
  return (
    typeof o.s === "string" &&
    typeof o.v === "string" &&
    typeof o.c === "string" &&
    typeof o.r === "string" &&
    typeof o.u === "string" &&
    typeof o.e === "number"
  );
}

const equal = (a: string, b: string): boolean => {
  const x = Buffer.from(a);
  const y = Buffer.from(b);
  return x.length === y.length && timingSafeEqual(x, y);
};

export interface BffStart {
  readonly location: string;
  readonly setCookie: string;
}

export type BffComplete =
  | { readonly ok: true; readonly location: string; readonly tokens: TokenResult }
  | { readonly ok: false; readonly location: string };

export const BFF_CLEAR_COOKIE = `${BFF_COOKIE}=; Path=/; Max-Age=0; Secure; HttpOnly; SameSite=Lax`;
const FAILED = "/?login=failed";

@Injectable()
export class BffLoginService {
  constructor(
    @Inject(APP_CONFIG) private readonly config: AppConfig,
    private readonly prisma: PrismaService,
    private readonly clock: ClockService,
    private readonly tokenEndpoint: TokenEndpointService,
  ) {}

  /** `host` es el de la request (ya resuelto por Express según los proxies de confianza). */
  async start(query: OAuthParams, host: string | undefined): Promise<BffStart> {
    const clientId = query.require("client_id");
    const client = await this.prisma.client.findFirst({
      where: { clientId, deletedAt: null, status: "active" },
    });
    if (
      client?.type !== "public" ||
      !client.cookieSession ||
      !client.grantTypes.includes("authorization_code")
    ) {
      throw new OAuthError("invalid_client", { reason: "BFF_CLIENT_INVALID" });
    }
    const candidates = client.redirectUris.filter((u) => {
      try {
        return new URL(u).pathname === BFF_CALLBACK_PATH;
      } catch {
        return false;
      }
    });
    const redirectUri =
      candidates.find((u) => new URL(u).host === host) ??
      (host === undefined ? candidates[0] : undefined);
    if (redirectUri === undefined) {
      throw new OAuthError("invalid_request", { reason: "BFF_REDIRECT_URI" });
    }
    const returnTo = query.get("return_to") ?? "/";
    if (!RETURN_TO.test(returnTo)) {
      throw new OAuthError("invalid_request", { reason: "BFF_RETURN_TO" });
    }
    const acr = query.get("acr_values");
    const maxAge = query.get("max_age");
    if (
      (acr !== undefined && !ACR_VALUES.test(acr)) ||
      (maxAge !== undefined && !MAX_AGE.test(maxAge))
    ) {
      throw new OAuthError("invalid_request", { reason: "BFF_STEP_UP_PARAMS" });
    }
    const state = randomToken(32);
    const verifier = randomToken(32);
    const pending: Pending = {
      s: state,
      v: verifier,
      c: client.clientId,
      r: returnTo,
      u: redirectUri,
      e: this.clock.nowDate().getTime() + TTL_SECONDS * 1000,
    };
    const url = new URL(`${this.config.issuer}/oauth2/authorize`);
    url.searchParams.set("response_type", "code");
    url.searchParams.set("client_id", client.clientId);
    url.searchParams.set("redirect_uri", redirectUri);
    if (client.scopes.length > 0) url.searchParams.set("scope", client.scopes.join(" "));
    url.searchParams.set("state", state);
    url.searchParams.set("code_challenge", pkceS256Challenge(verifier));
    url.searchParams.set("code_challenge_method", "S256");
    if (acr !== undefined) url.searchParams.set("acr_values", acr);
    if (maxAge !== undefined) url.searchParams.set("max_age", maxAge);
    const value = Buffer.from(JSON.stringify(pending), "utf8").toString("base64url");
    return {
      location: url.toString(),
      setCookie: `${BFF_COOKIE}=${value}; Path=/; Max-Age=${String(TTL_SECONDS)}; Secure; HttpOnly; SameSite=Lax`,
    };
  }

  private parse(cookieValue: string | undefined): Pending | undefined {
    if (cookieValue === undefined || !COOKIE_VALUE.test(cookieValue)) return undefined;
    try {
      const parsed: unknown = JSON.parse(Buffer.from(cookieValue, "base64url").toString("utf8"));
      return isPending(parsed) ? parsed : undefined;
    } catch {
      return undefined;
    }
  }

  async complete(
    query: OAuthParams,
    cookieValue: string | undefined,
    ip: string | undefined,
  ): Promise<BffComplete> {
    const pending = this.parse(cookieValue);
    const state = query.get("state");
    const code = query.get("code");
    if (
      pending === undefined ||
      state === undefined ||
      !equal(pending.s, state) ||
      pending.e <= this.clock.nowDate().getTime() ||
      query.has("error") ||
      code === undefined
    ) {
      return { ok: false, location: FAILED };
    }
    try {
      const { result } = await this.tokenEndpoint.execute({
        body: {
          grant_type: "authorization_code",
          code,
          redirect_uri: pending.u,
          client_id: pending.c,
          code_verifier: pending.v,
        },
        authorization: undefined,
        apiKey: undefined,
        dpopHeader: undefined,
        cookieHeader: undefined,
        csrfToken: undefined,
        origin: undefined,
        secFetchSite: undefined,
        ip,
      });
      return { ok: true, location: pending.r, tokens: result };
    } catch (e) {
      if (e instanceof OAuthError) return { ok: false, location: FAILED };
      throw e;
    }
  }
}
