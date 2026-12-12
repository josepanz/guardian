// Tipos del cliente saliente. Patrón: strategy — cada modo de autenticación implementa `apply` y el
// cliente no conoce ninguno en particular (OCP); `composite` los combina.
export interface OutgoingRequest {
  readonly method: string;
  readonly url: URL;
  /** Cabeceras mutables: la estrategia agrega las suyas. */
  readonly headers: Headers;
  /** Cuerpo crudo EXACTO que se enviará (GRS-1 firma su hash). */
  readonly body: Uint8Array;
}

export interface AuthStrategy {
  /** Nombre para diagnóstico (nunca incluye secretos). */
  readonly name: string;
  /** Agrega la credencial a la request; se invoca en CADA intento (cada firma lleva un nonce nuevo). */
  apply(req: OutgoingRequest): Promise<void>;
  /** Descarta credenciales cacheadas (tras un 401). Opcional. */
  invalidate?(): void;
}

export type FetchFn = (input: string, init?: RequestInit) => Promise<Response>;
