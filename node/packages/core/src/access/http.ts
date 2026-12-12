// Salida HTTP de los verificadores remotos (introspección, credentials/status, feed, siteverify).
// Patrón: gateway mínimo sobre `fetch` — https obligatorio (salvo `allowInsecureHttp` para pruebas),
// sin redirecciones, timeout explícito y tope de tamaño. Todo fallo de red o 5xx es `UnavailableError`
// (fallo cerrado): jamás se degrada a "aceptar".
import { UnavailableError } from "./errors.js";

export type FetchLike = (input: string, init?: RequestInit) => Promise<Response>;

export interface HttpOptions {
  readonly fetch?: FetchLike;
  readonly timeoutMs?: number;
  /** Solo para pruebas locales: permite `http:`. */
  readonly allowInsecureHttp?: boolean;
}

export const MAX_RESPONSE_BYTES = 256 * 1024;

export function assertSecureUrl(url: string, allowInsecureHttp: boolean | undefined): void {
  const u = new URL(url);
  if (u.protocol !== "https:" && !(allowInsecureHttp === true && u.protocol === "http:")) {
    throw new Error("INSECURE_URL");
  }
}

export type HeadersInput =
  Readonly<Record<string, string>> | (() => Promise<Record<string, string>>);

export async function resolveHeaders(h: HeadersInput | undefined): Promise<Record<string, string>> {
  if (h === undefined) return {};
  return typeof h === "function" ? h() : { ...h };
}

export interface JsonResponse {
  readonly status: number;
  readonly body: unknown;
}

export async function requestJson(
  url: string,
  init: RequestInit,
  o: HttpOptions,
  code: string,
): Promise<JsonResponse> {
  const doFetch: FetchLike = o.fetch ?? ((u, i) => fetch(u, i));
  let res: Response;
  try {
    res = await doFetch(url, {
      ...init,
      redirect: "error",
      signal: AbortSignal.timeout(o.timeoutMs ?? 5000),
    });
  } catch (cause) {
    throw new UnavailableError(code, cause);
  }
  if (res.status >= 500) throw new UnavailableError(code);
  const length = Number(res.headers.get("content-length") ?? "0");
  if (length > MAX_RESPONSE_BYTES) throw new UnavailableError(code);
  let text: string;
  try {
    text = await res.text();
  } catch (cause) {
    throw new UnavailableError(code, cause);
  }
  if (text.length > MAX_RESPONSE_BYTES) throw new UnavailableError(code);
  if (text === "") return { status: res.status, body: undefined };
  try {
    return { status: res.status, body: JSON.parse(text) as unknown };
  } catch {
    return { status: res.status, body: undefined };
  }
}

export function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}
