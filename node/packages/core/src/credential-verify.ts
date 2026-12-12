// Contrato de `POST /v1/credentials/verify` (spec/CREDENTIAL-VERIFY.md): validación del pedido,
// TTL y clave de caché. Patrón: funciones puras compartidas por el auth-server (que responde) y los
// adapters (que preguntan), para que las dos puntas apliquen las mismas reglas. Nunca se incluye
// la credencial en un mensaje de error.
import { createHash } from "node:crypto";
import { isIP } from "node:net";
import { b64uEncode, concat, lp, utf8 } from "./bytes.js";
import { fail } from "./errors.js";
import { isGrsScheme, parseGrsCanonical } from "./grs.js";

export const MAX_VERIFY_CACHE_TTL_SECONDS = 60;

interface Common {
  /** IP real del cliente final (literal IPv4 o IPv6), para la allowlist del cliente verificado. */
  readonly clientIp?: string | undefined;
}

export type VerifyCredentialRequest =
  | (Common & { readonly type: "api_key" | "basic"; readonly credential: string })
  | (Common & {
      readonly type: "grs1";
      readonly kid: string;
      readonly scheme: string;
      readonly canonical: string;
      readonly signature: string;
    });

/** Principal de una verificación válida (`active: true`). */
export interface VerifyCredentialResult {
  readonly active: true;
  readonly type: "api_key" | "basic" | "grs1";
  readonly client_id: string;
  readonly sub: string;
  readonly tenant: string;
  readonly scopes: readonly string[];
  readonly status: "active";
  readonly kid?: string;
  readonly profile?: string;
  readonly exp: number | null;
  readonly cache_ttl: number;
}

/** Caracteres de control de GRS-1 (< 0x20 y 0x7F), igual que la referencia. */
const CONTROL = /[\x00-\x1f\x7f]/;

const FIELDS: Readonly<Record<string, readonly string[]>> = {
  api_key: ["credential"],
  basic: ["credential"],
  grs1: ["kid", "scheme", "canonical", "signature"],
};

const isObject = (v: unknown): v is Record<string, unknown> =>
  typeof v === "object" && v !== null && !Array.isArray(v);

const isIpLiteral = (ip: unknown): ip is string =>
  typeof ip === "string" &&
  ip.length >= 1 &&
  ip.length <= 45 &&
  !ip.includes("%") &&
  !ip.includes("/") &&
  isIP(ip) !== 0;

/**
 * Valida el cuerpo del pedido en el orden de CREDENTIAL-VERIFY §3.1 y lo devuelve tipado. Rechaza
 * con `BAD_TYPE`, `UNKNOWN_FIELD`, `MISSING_FIELD`, `BAD_CREDENTIAL`, `BAD_KID`, `BAD_SCHEME`,
 * `BAD_SIGNATURE`, `BAD_CANONICAL` o `BAD_CLIENT_IP`.
 */
export function checkVerifyRequest(body: unknown): VerifyCredentialRequest {
  const type = isObject(body) ? body.type : undefined;
  if (!isObject(body) || typeof type !== "string" || !Object.hasOwn(FIELDS, type)) {
    return fail("BAD_TYPE");
  }
  const fields = FIELDS[type] ?? [];
  if (Object.keys(body).some((k) => k !== "type" && k !== "client_ip" && !fields.includes(k))) {
    fail("UNKNOWN_FIELD");
  }
  if (fields.some((k) => typeof body[k] !== "string")) fail("MISSING_FIELD");
  const text = (k: string): string => body[k] as string; // validado como string arriba
  const clientIp = "client_ip" in body ? body.client_ip : undefined;
  const ip = (): { clientIp?: string } => {
    if ("client_ip" in body && !isIpLiteral(clientIp)) fail("BAD_CLIENT_IP");
    return typeof clientIp === "string" ? { clientIp } : {};
  };
  if (type === "api_key" || type === "basic") {
    const credential = text("credential");
    if (credential.length < 1 || credential.length > 4096 || CONTROL.test(credential)) {
      fail("BAD_CREDENTIAL");
    }
    return { type, credential, ...ip() };
  }
  const kid = text("kid");
  const scheme = text("scheme");
  const signature = text("signature");
  const canonical = text("canonical");
  if (!/^[A-Za-z0-9._~-]{1,64}$/.test(kid)) fail("BAD_KID");
  if (!isGrsScheme(scheme)) fail("BAD_SCHEME");
  if (!/^[A-Za-z0-9_-]{1,4500}$/.test(signature) || signature.length % 4 === 1) {
    fail("BAD_SIGNATURE");
  }
  if (canonical.length < 1 || canonical.length > 8192) fail("BAD_CANONICAL");
  parseGrsCanonical(canonical);
  return { type: "grs1", kid, scheme, canonical, signature, ...ip() };
}

export interface VerifyCacheTtlInput {
  readonly type: string;
  /** Segundos Unix. */
  readonly now: number;
  /** TTL configurado en el servidor (se acota a 60). */
  readonly configuredTtl: number;
  /** Segundos Unix en que la credencial deja de valer, o `null`. */
  readonly exp: number | null;
}

/** `cache_ttl` de §5.1/§6: 0 para `grs1`, el tope de 60 s y el vencimiento de la credencial. */
export function verifyCacheTtl(i: VerifyCacheTtlInput): number {
  if (i.type !== "api_key" && i.type !== "basic" && i.type !== "grs1") return fail("BAD_TYPE");
  const base =
    i.type === "grs1" ? 0 : Math.min(Math.max(i.configuredTtl, 0), MAX_VERIFY_CACHE_TTL_SECONDS);
  return i.exp === null ? base : Math.min(base, Math.max(0, i.exp - i.now));
}

/** Clave de caché de §6: `b64u(SHA-256("cv1" ‖ LP(type) ‖ LP(credential)))`. */
export function verifyCacheKey(type: string, credential: string): string {
  if (type === "grs1") return fail("NOT_CACHEABLE");
  if (type !== "api_key" && type !== "basic") return fail("BAD_TYPE");
  return b64uEncode(
    createHash("sha256")
      .update(concat(utf8("cv1"), lp(type), lp(credential)))
      .digest(),
  );
}
