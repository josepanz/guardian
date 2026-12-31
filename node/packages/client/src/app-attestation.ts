// Grant `urn:guardian:grant-type:app-attestation`: token de cliente sin usuario a cambio de la
// atestación de la app. Patrón: strategy — la app aporta `prove` (Play Integrity o App Attest, que
// dependen del sistema operativo); acá van el desafío, el canje, la caché y el single-flight.
// DPoP (RFC 9449) opcional: con `dpop` el canje lleva la prueba, el token sale ligado a la clave y
// cada request saliente va con `Authorization: DPoP` y una prueba nueva (con `ath`).
import { sha256B64u, type DpopSigner } from "@josepanz/guardian-core";
import type { AuthStrategy, FetchFn } from "./types.js";

export const APP_ATTESTATION_GRANT = "urn:guardian:grant-type:app-attestation";

/** Prueba de la app sobre el desafío recibido. */
export type AppAttestationProof =
  | { readonly platform: "android"; readonly integrityToken: string }
  | {
      readonly platform: "ios";
      readonly keyId: string;
      readonly attestationObject: string;
      /** Opcional: SHA-256 (base64) del desafío; el servidor lo calcula igual y exige que coincida. */
      readonly clientDataHash?: string;
    }
  | {
      readonly platform: "ios";
      readonly keyId: string;
      readonly assertion: string;
      readonly clientDataHash?: string;
    };

export interface AppAttestationOptions {
  /** Issuer de guardian; de acá salen `/v1/native/attestation/challenge` y `/oauth2/token`. */
  readonly baseUrl: string;
  readonly clientId: string;
  /** Usa `challenge` como `nonce` de Play Integrity o como `clientData` de App Attest. */
  readonly prove: (challenge: string) => Promise<AppAttestationProof>;
  readonly scope?: string;
  readonly audience?: string;
  /**
   * DPoP opcional (RFC 9449): firma la prueba del canje y de cada request saliente. Con él, el
   * servidor debe devolver `token_type: DPoP` (si no, `TOKEN_RESPONSE_INVALID`).
   */
  readonly dpop?: DpopSigner;
  /** La estrategia renueva este tiempo ANTES de vencer (default 30 s). */
  readonly refreshSkewSeconds?: number;
  readonly fetch?: FetchFn;
  readonly timeoutMs?: number;
  readonly allowInsecureHttp?: boolean;
  /** Reloj en segundos Unix (pruebas). */
  readonly now?: () => number;
}

export interface AppAttestationChallenge {
  readonly challenge: string;
  readonly expiresIn: number;
}

export interface AppAttestationToken {
  readonly accessToken: string;
  readonly expiresIn: number;
  readonly scope: string;
  /** `Bearer`, o `DPoP` si el token quedó ligado a la clave de `dpop`. */
  readonly tokenType: "Bearer" | "DPoP";
}

function endpoint(o: AppAttestationOptions, path: string): string {
  const url = `${trimTrailingSlashes(o.baseUrl)}${path}`;
  const { protocol } = new URL(url);
  if (protocol !== "https:" && !(o.allowInsecureHttp === true && protocol === "http:")) {
    throw new Error("INSECURE_TOKEN_URL");
  }
  return url;
}

async function send(
  o: AppAttestationOptions,
  url: string,
  contentType: string,
  body: string,
  dpopProof?: string,
): Promise<Response> {
  const doFetch: FetchFn = o.fetch ?? ((u, i) => fetch(u, i));
  const headers: Record<string, string> = {
    "content-type": contentType,
    accept: "application/json",
  };
  if (dpopProof !== undefined) headers.dpop = dpopProof;
  try {
    return await doFetch(url, {
      method: "POST",
      headers,
      body,
      redirect: "error",
      signal: AbortSignal.timeout(o.timeoutMs ?? 5000),
    });
  } catch (cause) {
    throw new Error("TOKEN_ENDPOINT_UNREACHABLE", { cause });
  }
}

async function jsonOf(res: Response): Promise<Record<string, unknown>> {
  const json: unknown = res.ok ? await res.json().catch(() => undefined) : undefined;
  if (typeof json !== "object" || json === null) throw new Error("TOKEN_REQUEST_FAILED");
  return json as Record<string, unknown>;
}

async function post(
  o: AppAttestationOptions,
  path: string,
  contentType: string,
  body: string,
): Promise<Record<string, unknown>> {
  return jsonOf(await send(o, endpoint(o, path), contentType, body));
}

/**
 * POST al token endpoint con prueba DPoP. Si el servidor pide nonce (`use_dpop_nonce` + cabecera
 * `DPoP-Nonce`, RFC 9449 §8) se reintenta UNA vez con ese nonce y una prueba nueva.
 */
async function postWithDpop(
  o: AppAttestationOptions,
  dpop: DpopSigner,
  path: string,
  body: string,
): Promise<Record<string, unknown>> {
  const url = endpoint(o, path);
  const form = "application/x-www-form-urlencoded";
  const first = await send(o, url, form, body, await dpop.proof({ htm: "POST", htu: url }));
  if (first.status === 400) {
    const nonce = first.headers.get("dpop-nonce");
    const err: unknown = await first
      .clone()
      .json()
      .catch(() => undefined);
    const asks =
      typeof err === "object" &&
      err !== null &&
      (err as { error?: unknown }).error === "use_dpop_nonce";
    if (asks && nonce !== null && nonce !== "") {
      return jsonOf(
        await send(o, url, form, body, await dpop.proof({ htm: "POST", htu: url, nonce })),
      );
    }
  }
  return jsonOf(first);
}

export async function requestAppAttestationChallenge(
  o: AppAttestationOptions,
): Promise<AppAttestationChallenge> {
  const body = await post(
    o,
    "/v1/native/attestation/challenge",
    "application/json",
    JSON.stringify({ client_id: o.clientId }),
  );
  const { challenge, expires_in: expiresIn } = body;
  if (typeof challenge !== "string" || challenge === "" || typeof expiresIn !== "number") {
    throw new Error("TOKEN_RESPONSE_INVALID");
  }
  return { challenge, expiresIn };
}

function proofParams(p: AppAttestationProof): Record<string, string> {
  if (p.platform === "android") return { platform: p.platform, integrity_token: p.integrityToken };
  return {
    platform: p.platform,
    key_id: p.keyId,
    ...("assertion" in p
      ? { assertion: p.assertion }
      : { attestation_object: p.attestationObject }),
    ...(p.clientDataHash === undefined ? {} : { client_data_hash: p.clientDataHash }),
  };
}

/** Flujo completo sin caché: desafío, prueba de la app y canje. */
export async function requestAppAttestationToken(
  o: AppAttestationOptions,
): Promise<AppAttestationToken> {
  const { challenge } = await requestAppAttestationChallenge(o);
  const form = new URLSearchParams({
    grant_type: APP_ATTESTATION_GRANT,
    client_id: o.clientId,
    challenge,
    ...proofParams(await o.prove(challenge)),
  });
  if (o.scope !== undefined) form.set("scope", o.scope);
  if (o.audience !== undefined) form.set("audience", o.audience);
  const body =
    o.dpop === undefined
      ? await post(o, "/oauth2/token", "application/x-www-form-urlencoded", form.toString())
      : await postWithDpop(o, o.dpop, "/oauth2/token", form.toString());
  const { access_token: token, expires_in: expiresIn, token_type: type, scope } = body;
  // Con DPoP el token TIENE que salir ligado; sin DPoP, Bearer (o sin token_type).
  const typeOk =
    o.dpop === undefined
      ? type === undefined || (typeof type === "string" && type.toLowerCase() === "bearer")
      : typeof type === "string" && type.toLowerCase() === "dpop";
  if (
    typeof token !== "string" ||
    token === "" ||
    typeof expiresIn !== "number" ||
    !(expiresIn > 0) ||
    !typeOk
  ) {
    throw new Error("TOKEN_RESPONSE_INVALID");
  }
  return {
    accessToken: token,
    expiresIn,
    scope: typeof scope === "string" ? scope : "",
    tokenType: o.dpop === undefined ? "Bearer" : "DPoP",
  };
}

/** Estrategia de auth saliente con el token de atestación: caché, renovación y single-flight. */
export function appAttestation(o: AppAttestationOptions): AuthStrategy {
  const now = o.now ?? ((): number => Math.floor(Date.now() / 1000));
  const skew = o.refreshSkewSeconds ?? 30;
  let cached: { readonly value: string; readonly refreshAt: number } | undefined;
  let inflight: Promise<string> | undefined;

  async function current(): Promise<string> {
    if (cached !== undefined && now() < cached.refreshAt) return cached.value;
    inflight ??= requestAppAttestationToken(o)
      .then((t) => {
        cached = { value: t.accessToken, refreshAt: now() + t.expiresIn - skew };
        return t.accessToken;
      })
      .finally(() => {
        inflight = undefined;
      });
    return inflight;
  }

  return {
    name: "appAttestation",
    apply: async (req) => {
      const token = await current();
      if (o.dpop === undefined) {
        req.headers.set("authorization", `Bearer ${token}`);
        return;
      }
      // RFC 9449 §7: esquema DPoP y una prueba nueva por request, con `ath` del token.
      const htu = `${req.url.protocol}//${req.url.host}${req.url.pathname}`;
      req.headers.set("authorization", `DPoP ${token}`);
      req.headers.set(
        "dpop",
        await o.dpop.proof({ htm: req.method.toUpperCase(), htu, ath: sha256B64u(token) }),
      );
    },
    invalidate: () => {
      cached = undefined;
    },
  };
}

/** Quita las barras finales sin regex (evita backtracking con entradas largas). */
function trimTrailingSlashes(s: string): string {
  let end = s.length;
  while (end > 0 && s.charCodeAt(end - 1) === 47) end--;
  return s.slice(0, end);
}
