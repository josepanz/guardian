// `GuardianPassportStrategy`: UNA clase genérica para Passport (Express y Nest) que delega en el mismo
// pipeline (extractor -> verifier -> resolver) y en la misma política. Patrón: adapter estructural —
// no importa `passport` (peer opcional del adapter): implementa el contrato `authenticate` y usa los
// callbacks `success/fail/error` que Passport inyecta. No hay una estrategia por tipo de credencial.
import { AccessError } from "./errors.js";
import { guardianRequestFrom, type NodeRequestLike } from "./node-request.js";
import type { GuardianPipeline } from "./pipeline.js";
import { evaluatePolicy, leaf, type PolicyNode } from "./policy.js";

export interface GuardianPassportOptions {
  /** Nombre de la estrategia en Passport (default `guardian`). */
  readonly name?: string;
  /** Política a aplicar (default: solo autenticado, con cualquier credencial registrada). */
  readonly policy?: PolicyNode;
}

export class GuardianPassportStrategy {
  readonly name: string;
  // Los inyecta Passport sobre la instancia al autenticar.
  declare success: (user: unknown, info?: unknown) => void;
  declare fail: (challenge?: unknown, status?: number) => void;
  declare error: (err: unknown) => void;
  // Campos normales (no `#privados`): Passport crea la estrategia por `Object.create(instancia)`.
  private readonly policy: PolicyNode;

  constructor(
    private readonly pipeline: GuardianPipeline,
    options: GuardianPassportOptions = {},
  ) {
    this.name = options.name ?? "guardian";
    this.policy = options.policy ?? leaf({ authenticated: true });
  }

  authenticate(req: NodeRequestLike): void {
    evaluatePolicy(this.pipeline, guardianRequestFrom(req), this.policy).then(
      (principal) => {
        this.success(principal);
      },
      (e: unknown) => {
        if (e instanceof AccessError && e.status !== 503) {
          this.fail(e.wwwAuthenticate ?? e.message, e.status);
        } else {
          this.error(e);
        }
      },
    );
  }
}
