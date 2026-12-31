// Grant `urn:guardian:grant-type:app-attestation`: token de cliente sin usuario a cambio de la
// atestación de la app. Patrón: strategy — la app aporta `prove` (Play Integrity o App Attest, que
// dependen del sistema operativo); acá van el desafío, el canje, la caché y el single-flight.
import type { AuthStrategy, FetchFn } from "./types.js";

export const APP_ATTESTATION_GRANT = "urn:guardian:grant-type:app-attestation";

/** Prueba de la app sobre el desafío recibido. */
export type AppAttestationProof =
  | { readonly platform: "android"; readonly integrityToken: string }
  | { readonly platform: "ios"; readonly keyId: string; readonly attestationObject: string }
  | { readonly platform: "ios"; readonly keyId: string; readonly assertion: string };

export interface AppAttestationOptions {
  /** Issuer de guardian; de acá salen `/v1/native/attestation/challenge` y `/oauth2/token`. */
  readonly baseUrl: string;
  readonly clientId: string;
  /** Usa `challenge` como `nonce` de Play Integrity o como `clientData` de App Attest. */
  readonly prove: (challenge: string) => Promise<AppAttestationProof>;
  readonly scope?: string;
  readonly audience?: string;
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
}

async function post(
  o: AppAttestationOptions,
  path: string,
  contentType: string,
  body: string,
): Promise<Record<string, unknown>> {
  const url = `${trimTrailingSlashes(o.baseUrl)}${path}`;
  const { protocol } = new URL(url);
  if (protocol !== "https:" && !(o.allowInsecureHttp === true && protocol === "http:")) {
    throw new Error("INSECURE_TOKEN_URL");
  }
  const doFetch: FetchFn = o.fetch ?? ((u, i) => fetch(u, i));
  let res: Response;
  try {
    res = await doFetch(url, {
      method: "POST",
      headers: { "content-type": contentType, accept: "application/json" },
      body,
      redirect: "error",
      signal: AbortSignal.timeout(o.timeoutMs ?? 5000),
    });
  } catch (cause) {
    throw new Error("TOKEN_ENDPOINT_UNREACHABLE", { cause });
  }
  const json: unknown = res.ok ? await res.json().catch(() => undefined) : undefined;
  if (typeof json !== "object" || json === null) throw new Error("TOKEN_REQUEST_FAILED");
  return json as Record<string, unknown>;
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
  const body = await post(o, "/oauth2/token", "application/x-www-form-urlencoded", form.toString());
  const { access_token: token, expires_in: expiresIn, token_type: type, scope } = body;
  if (
    typeof token !== "string" ||
    token === "" ||
    typeof expiresIn !== "number" ||
    !(expiresIn > 0) ||
    (typeof type === "string" && type.toLowerCase() !== "bearer")
  ) {
    throw new Error("TOKEN_RESPONSE_INVALID");
  }
  return { accessToken: token, expiresIn, scope: typeof scope === "string" ? scope : "" };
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
      req.headers.set("authorization", `Bearer ${await current()}`);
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
