// Prueba de posesión de tokens con `cnf` (spec/CREDENTIAL-VERIFY.md §9). Patrón: strategy por
// miembro de `cnf` — `jkt` se verifica con DPoP (RFC 9449, primitivas del core) y `x5t#S256` con el
// thumbprint del certificado cliente que informa la aplicación o su proxy de confianza (RFC 8705).
// Fallo cerrado: sin configuración para el miembro presente, un miembro desconocido o una prueba
// ausente o inválida rechazan; sin store para el `jti` de DPoP, 503.
import { ctEqual } from "../bytes.js";
import { verifyDpopProof } from "../dpop.js";
import { sha256B64u } from "../oauth.js";
import type { NonceStore } from "../nonce-store.js";
import { AuthenticationError, UnavailableError } from "./errors.js";
import { isRecord } from "./http.js";
import type { GuardianRequest } from "./pipeline.js";

export interface DpopConfirmation {
  /** Store de `jti` de un solo uso (el anti-replay de RFC 9449 §11.1). */
  readonly store: NonceStore;
  /** Antigüedad máxima y tolerancia a futuro de `iat` (default 60 s). */
  readonly maxAgeSeconds?: number;
  /**
   * URL pública absoluta (sin query) contra la que se compara `htu`. Por defecto
   * `https://<host><ruta>`; detrás de un proxy que cambie el host o el esquema, se provee.
   */
  readonly publicUrl?: (request: GuardianRequest) => string;
}

export interface ConfirmationOptions {
  readonly dpop?: DpopConfirmation;
  /** Thumbprint `b64u(SHA-256(DER))` del certificado cliente de la conexión, si lo hay. */
  readonly mtlsThumbprint?: (
    request: GuardianRequest,
  ) => string | undefined | Promise<string | undefined>;
}

function single(req: GuardianRequest, name: string): string | undefined {
  const v = req.headers[name];
  if (typeof v !== "string") return undefined;
  // Node une los duplicados con ", ": un valor con coma o espacio no es una prueba DPoP.
  const dupes = req.rawHeaders?.filter((h, i) => i % 2 === 0 && h.toLowerCase() === name).length;
  return dupes !== undefined && dupes > 1 ? undefined : v;
}

function defaultUrl(req: GuardianRequest): string {
  const host = single(req, "host");
  if (host === undefined) throw new AuthenticationError("DPOP_NO_HOST");
  const q = req.target.indexOf("?");
  return `https://${host}${q < 0 ? req.target : req.target.slice(0, q)}`;
}

/**
 * Verifica el `cnf` de un token ya validado. Sin `cnf` no hace nada; con `cnf` exige la prueba que
 * corresponda a cada miembro (`jkt`: DPoP, `x5t#S256`: mTLS). `accessToken` es el token presentado.
 */
export async function assertConfirmation(
  claims: Readonly<Record<string, unknown>>,
  accessToken: string,
  ctx: { readonly request: GuardianRequest; readonly now: number },
  options: ConfirmationOptions | undefined,
): Promise<void> {
  const cnf = claims.cnf;
  if (cnf === undefined) return;
  if (!isRecord(cnf)) throw new AuthenticationError("TOKEN_BOUND_UNSUPPORTED");
  const { jkt } = cnf;
  const x5t = cnf["x5t#S256"];
  if (typeof jkt !== "string" && typeof x5t !== "string") {
    throw new AuthenticationError("TOKEN_BOUND_UNSUPPORTED");
  }
  if (jkt !== undefined) await checkDpop(jkt, accessToken, ctx, options?.dpop);
  if (x5t !== undefined) await checkMtls(x5t, ctx.request, options?.mtlsThumbprint);
}

async function checkDpop(
  jkt: unknown,
  accessToken: string,
  ctx: { readonly request: GuardianRequest; readonly now: number },
  cfg: DpopConfirmation | undefined,
): Promise<void> {
  if (typeof jkt !== "string" || cfg === undefined) {
    throw new AuthenticationError("TOKEN_BOUND_UNSUPPORTED");
  }
  const proof = single(ctx.request, "dpop");
  if (proof === undefined) throw new AuthenticationError("DPOP_MISSING");
  const window = cfg.maxAgeSeconds ?? 60;
  const verified = verifyDpopProof({
    proof,
    method: ctx.request.method,
    url: (cfg.publicUrl ?? defaultUrl)(ctx.request),
    now: ctx.now,
    maxAgeSeconds: window,
    accessToken,
  });
  if (!ctEqual(verified.jkt, jkt)) throw new AuthenticationError("DPOP_KEY_MISMATCH");
  let fresh: boolean;
  try {
    fresh = await cfg.store.consume(`dpop:${sha256B64u(verified.jti)}`, 2 * window);
  } catch {
    throw new UnavailableError("STORE_UNAVAILABLE");
  }
  if (!fresh) throw new AuthenticationError("DPOP_REPLAYED");
}

async function checkMtls(
  x5t: unknown,
  request: GuardianRequest,
  provider: ConfirmationOptions["mtlsThumbprint"],
): Promise<void> {
  if (typeof x5t !== "string" || provider === undefined) {
    throw new AuthenticationError("TOKEN_BOUND_UNSUPPORTED");
  }
  const presented = await provider(request);
  if (presented === undefined) throw new AuthenticationError("MTLS_NO_CERTIFICATE");
  if (!ctEqual(presented, x5t)) throw new AuthenticationError("MTLS_KEY_MISMATCH");
}
