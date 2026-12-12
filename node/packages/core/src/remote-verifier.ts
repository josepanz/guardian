// REMOTE-VERIFIER (spec/REMOTE-VERIFIER.md): contrato de ida y vuelta firmado con GRS-1 entre guardian y
// el verificador de un integrador. Patrón: facade sobre GRS-1 — fija kids, headers firmados y claves por
// dirección para que el integrador (Node o Java) y guardian no reimplementen nada; solo exponen
// "firmar/verificar pedido" y "firmar/verificar respuesta".
import { concat, ctEqual, lp, utf8, wipe } from "./bytes.js";
import { fail } from "./errors.js";
import {
  DEFAULT_SKEW_SECONDS,
  signRequest,
  signRequestWithNonce,
  verifyRequestSignature,
  type SignedRequest,
  type VerifiedRequest,
} from "./grs.js";
import { hkdfExpand } from "./hkdf.js";

export const REMOTE_VERIFIER_REQUEST_KID = "gdn";
export const REMOTE_VERIFIER_RESPONSE_KID = "rv";
/** Header que liga la respuesta al pedido: lleva el nonce GRS-1 del pedido. */
export const REMOTE_VERIFIER_NONCE_HEADER = "x-gdn-request-nonce";
const JSON_TYPE = "application/json";
const MIN_SHARED_BYTES = 32;

export type RemoteVerifierDirection = "request" | "response";

/** Identidad del pedido: método, request-target (`/ruta?query`) y host. La respuesta firma los mismos. */
export interface RemoteVerifierCall {
  readonly method: string;
  readonly target: string;
  readonly host: string;
}

/** `K_dir = HKDF-Expand(shared, "rv1" ‖ LP(dirección), 32)`: la firma de una dirección no vale para la otra. */
export function remoteVerifierKey(shared: Uint8Array, direction: string): Buffer {
  if (shared.length < MIN_SHARED_BYTES) return fail("BAD_SHARED_SECRET");
  if (direction !== "request" && direction !== "response") return fail("BAD_DIRECTION");
  return hkdfExpand(shared, concat(utf8("rv1"), lp(direction)), 32);
}

function grsRequest(
  call: RemoteVerifierCall,
  contentType: string,
  body: Uint8Array,
  extra: readonly (readonly [string, string])[] = [],
) {
  return {
    method: call.method,
    target: call.target,
    headers: [["host", call.host], ["content-type", contentType], ...extra] as [string, string][],
    body,
  };
}

export interface SignRemoteVerifierRequestOptions {
  readonly shared: Uint8Array;
  readonly call: RemoteVerifierCall;
  /** Cuerpo JSON exacto que se envía. */
  readonly body: Uint8Array;
  /** Segundos Unix. */
  readonly ts: number;
}

/** Firma el pedido de guardian al verificador (kid `gdn`, headers `host;content-type`). */
export function signRemoteVerifierRequest(opts: SignRemoteVerifierRequestOptions): SignedRequest {
  const key = remoteVerifierKey(opts.shared, "request");
  try {
    return signRequest({
      kid: REMOTE_VERIFIER_REQUEST_KID,
      key: { alg: "hmac", key },
      request: grsRequest(opts.call, JSON_TYPE, opts.body),
      signedHeaders: ["host", "content-type"],
      ts: opts.ts,
    });
  } finally {
    wipe(key);
  }
}

/** Variante con nonce inyectado: solo para vectores (no se reexporta). */
export function signRemoteVerifierRequestWithNonce(
  opts: SignRemoteVerifierRequestOptions,
  nonce: Uint8Array,
): SignedRequest {
  const key = remoteVerifierKey(opts.shared, "request");
  try {
    return signRequestWithNonce(
      {
        kid: REMOTE_VERIFIER_REQUEST_KID,
        key: { alg: "hmac", key },
        request: grsRequest(opts.call, JSON_TYPE, opts.body),
        signedHeaders: ["host", "content-type"],
        ts: opts.ts,
      },
      nonce,
    );
  } finally {
    wipe(key);
  }
}

export interface VerifyRemoteVerifierRequestOptions {
  readonly shared: Uint8Array;
  readonly call: RemoteVerifierCall;
  readonly contentType: string;
  readonly body: Uint8Array;
  readonly authorization: string;
  /** Segundos Unix. */
  readonly now: number;
  readonly skewSeconds?: number;
}

/**
 * Lado del integrador: verifica firma y skew del pedido. NO consume el nonce: el integrador DEBE
 * registrarlo (`kid:nonce`) en su propio `NonceStore` para rechazar repeticiones.
 */
export function verifyRemoteVerifierRequest(
  opts: VerifyRemoteVerifierRequestOptions,
): VerifiedRequest {
  const key = remoteVerifierKey(opts.shared, "request");
  try {
    return verifyRequestSignature({
      request: grsRequest(opts.call, opts.contentType, opts.body),
      authorization: opts.authorization,
      keys: (kid) => (kid === REMOTE_VERIFIER_REQUEST_KID ? { alg: "hmac", key } : undefined),
      now: opts.now,
      ...(opts.skewSeconds === undefined ? {} : { skewSeconds: opts.skewSeconds }),
    });
  } finally {
    wipe(key);
  }
}

export interface SignRemoteVerifierResponseOptions {
  readonly shared: Uint8Array;
  /** El MISMO método, target y host del pedido que se responde. */
  readonly call: RemoteVerifierCall;
  readonly contentType: string;
  readonly body: Uint8Array;
  /** Nonce GRS-1 del pedido (`nonce` del `Authorization` recibido). */
  readonly requestNonce: string;
  /** Segundos Unix. */
  readonly ts: number;
}

export interface SignedRemoteVerifierResponse extends SignedRequest {
  /** Valor del header `x-gdn-request-nonce` que debe enviar la respuesta. */
  readonly requestNonceHeader: string;
}

function signResponse(
  opts: SignRemoteVerifierResponseOptions,
  nonce: Uint8Array | undefined,
): SignedRemoteVerifierResponse {
  const key = remoteVerifierKey(opts.shared, "response");
  try {
    const sign = {
      kid: REMOTE_VERIFIER_RESPONSE_KID,
      key: { alg: "hmac" as const, key },
      request: grsRequest(opts.call, opts.contentType, opts.body, [
        [REMOTE_VERIFIER_NONCE_HEADER, opts.requestNonce],
      ]),
      signedHeaders: ["host", "content-type", REMOTE_VERIFIER_NONCE_HEADER],
      ts: opts.ts,
    };
    const signed = nonce === undefined ? signRequest(sign) : signRequestWithNonce(sign, nonce);
    return { ...signed, requestNonceHeader: opts.requestNonce };
  } finally {
    wipe(key);
  }
}

/** Lado del integrador: firma la respuesta `{subject, claims}` ligada al nonce del pedido (kid `rv`). */
export function signRemoteVerifierResponse(
  opts: SignRemoteVerifierResponseOptions,
): SignedRemoteVerifierResponse {
  return signResponse(opts, undefined);
}

/** Variante con nonce inyectado: solo para vectores (no se reexporta). */
export function signRemoteVerifierResponseWithNonce(
  opts: SignRemoteVerifierResponseOptions,
  nonce: Uint8Array,
): SignedRemoteVerifierResponse {
  return signResponse(opts, nonce);
}

export interface VerifyRemoteVerifierResponseOptions {
  readonly shared: Uint8Array;
  /** Método, target y host del pedido que guardian envió. */
  readonly call: RemoteVerifierCall;
  /** Nonce GRS-1 del pedido que guardian envió. */
  readonly requestNonce: string;
  /** `Authorization` de la respuesta (puede faltar). */
  readonly authorization: string | null | undefined;
  /** `x-gdn-request-nonce` de la respuesta (puede faltar). */
  readonly echoedNonce: string | null | undefined;
  readonly contentType: string;
  readonly body: Uint8Array;
  /** Segundos Unix. */
  readonly now: number;
  readonly skewSeconds?: number;
}

/**
 * Lado de guardian: la respuesta solo vale si trae firma, el eco del nonce es el del pedido, y la
 * firma de vuelta (kid `rv`) es válida y está dentro de la skew. Si no, lanza `GuardianError`.
 */
export function verifyRemoteVerifierResponse(
  opts: VerifyRemoteVerifierResponseOptions,
): VerifiedRequest {
  const { authorization, echoedNonce } = opts;
  if (
    authorization === undefined ||
    authorization === null ||
    authorization === "" ||
    echoedNonce === undefined ||
    echoedNonce === null ||
    echoedNonce === ""
  ) {
    return fail("MISSING_RESPONSE_SIGNATURE");
  }
  if (!ctEqual(utf8(echoedNonce), utf8(opts.requestNonce))) return fail("NONCE_MISMATCH");
  const key = remoteVerifierKey(opts.shared, "response");
  try {
    return verifyRequestSignature({
      request: grsRequest(opts.call, opts.contentType, opts.body, [
        [REMOTE_VERIFIER_NONCE_HEADER, echoedNonce],
      ]),
      authorization,
      keys: (kid) => (kid === REMOTE_VERIFIER_RESPONSE_KID ? { alg: "hmac", key } : undefined),
      now: opts.now,
      skewSeconds: opts.skewSeconds ?? DEFAULT_SKEW_SECONDS,
    });
  } finally {
    wipe(key);
  }
}
