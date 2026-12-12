// Pipeline único de credenciales: CredentialExtractor -> CredentialVerifier -> PrincipalResolver.
// Patrón: registry (OCP) + chain. Agregar un tipo de credencial es registrar una entrada nueva; el
// guard de cada framework no cambia. Fallo cerrado: sin handlers, sin credencial, con credenciales
// ambiguas o con un verificador caído, la request se rechaza. La verificación se memoiza por
// request y tipo, así `anyOf()` no consume dos veces un nonce GRS-1 ni repite una introspección.
import { AccessError, AuthenticationError, toAccessError } from "./errors.js";

/** Request neutral al framework; los adapters la arman a partir de la request de Node. */
export interface GuardianRequest {
  readonly method: string;
  /** Request-target tal como llegó: `/ruta?query`. */
  readonly target: string;
  /** Cabeceras en minúscula (como las expone Node). */
  readonly headers: Readonly<Record<string, string | readonly string[] | undefined>>;
  readonly rawHeaders?: readonly string[] | undefined;
  /** Cuerpo crudo EXACTO (GRS-1 firma su hash). `undefined` = no capturado. */
  readonly body?: Uint8Array | undefined;
  readonly ip?: string | undefined;
}

export type PrincipalKind = "user" | "client";

export interface Principal {
  readonly kind: PrincipalKind;
  /** Tipo de credencial con el que se autenticó esta request (`bearer`, `api_key`, ...). */
  readonly credentialType: string;
  readonly subject: string;
  readonly tenant?: string | undefined;
  readonly clientId?: string | undefined;
  readonly scopes: readonly string[];
  readonly permissions: readonly string[];
  readonly acr?: string | undefined;
  readonly amr?: readonly string[] | undefined;
  /** Segundos Unix. */
  readonly authTime?: number | undefined;
  readonly kid?: string | undefined;
  readonly claims: Readonly<Record<string, unknown>>;
}

export interface VerificationContext {
  readonly request: GuardianRequest;
  /** Segundos Unix. */
  readonly now: number;
}

export interface CredentialExtractor {
  readonly type: string;
  /** Devuelve la credencial cruda o `undefined` si la request no trae este tipo. */
  extract(request: GuardianRequest): string | undefined;
}

export interface CredentialVerifier<V> {
  /** Lanza ante cualquier rechazo; nunca devuelve "inválido" como valor. */
  verify(credential: string, ctx: VerificationContext): Promise<V>;
}

export interface PrincipalResolver<V> {
  resolve(verified: V, credentialType: string): Principal;
}

export interface CredentialDefinition<V> {
  readonly extractor: CredentialExtractor;
  readonly verifier: CredentialVerifier<V>;
  readonly resolver: PrincipalResolver<V>;
}

/** Entrada registrada: el tipo `V` del verificador queda encapsulado. */
export interface RegisteredCredential {
  readonly type: string;
  extract(request: GuardianRequest): string | undefined;
  authenticate(credential: string, ctx: VerificationContext): Promise<Principal>;
}

export function defineCredential<V>(def: CredentialDefinition<V>): RegisteredCredential {
  return {
    type: def.extractor.type,
    extract: (request) => def.extractor.extract(request),
    authenticate: async (credential, ctx) =>
      def.resolver.resolve(await def.verifier.verify(credential, ctx), def.extractor.type),
  };
}

export class CredentialRegistry {
  readonly #entries = new Map<string, RegisteredCredential>();

  register(entry: RegisteredCredential): this {
    if (this.#entries.has(entry.type)) throw new Error(`CREDENTIAL_TYPE_DUPLICATED:${entry.type}`);
    this.#entries.set(entry.type, entry);
    return this;
  }

  get size(): number {
    return this.#entries.size;
  }

  types(): string[] {
    return [...this.#entries.keys()];
  }

  /** Entradas, opcionalmente acotadas a los tipos aceptados. */
  select(accept?: readonly string[]): RegisteredCredential[] {
    const all = [...this.#entries.values()];
    return accept === undefined ? all : all.filter((e) => accept.includes(e.type));
  }
}

export interface PipelineOptions {
  readonly credentials: readonly RegisteredCredential[];
  /** Reloj en segundos Unix (default: reloj del sistema). */
  readonly now?: () => number;
}

export class GuardianPipeline {
  readonly registry = new CredentialRegistry();
  readonly #now: () => number;
  readonly #memo = new WeakMap<GuardianRequest, Map<string, Promise<Principal>>>();

  constructor(options: PipelineOptions) {
    // Fallo cerrado: un guard sin ningún tipo de credencial configurado nunca autenticaría a nadie.
    if (options.credentials.length === 0) throw new Error("GUARDIAN_NO_CREDENTIALS_CONFIGURED");
    for (const c of options.credentials) this.registry.register(c);
    this.#now = options.now ?? ((): number => Math.floor(Date.now() / 1000));
  }

  nowSeconds(): number {
    return this.#now();
  }

  /** Autentica la request con alguno de los tipos aceptados (todos, si no se indica). */
  async authenticate(request: GuardianRequest, accept?: readonly string[]): Promise<Principal> {
    const found: { entry: RegisteredCredential; credential: string }[] = [];
    for (const entry of this.registry.select(accept)) {
      const credential = entry.extract(request);
      if (credential !== undefined) found.push({ entry, credential });
    }
    const [only, ...rest] = found;
    if (only === undefined) throw new AuthenticationError("NO_CREDENTIAL");
    if (rest.length > 0) throw new AuthenticationError("AMBIGUOUS_CREDENTIALS");

    let perRequest = this.#memo.get(request);
    if (perRequest === undefined) {
      perRequest = new Map();
      this.#memo.set(request, perRequest);
    }
    let pending = perRequest.get(only.entry.type);
    if (pending === undefined) {
      pending = only.entry
        .authenticate(only.credential, { request, now: this.#now() })
        .catch((e: unknown) => {
          throw e instanceof AccessError ? e : toAccessError(e);
        });
      perRequest.set(only.entry.type, pending);
    }
    return pending;
  }
}
