// Cadena de failover con circuit breaker por proveedor. Patrón: chain of responsibility sobre
// strategies — se prueba cada proveedor en el orden configurado; cada uno va detrás de su propio
// breaker (`opossum`): tras suficientes fallos el circuito se abre y se lo salta sin esperar un
// timeout; vencido `resetTimeout` deja pasar una prueba y, si sale bien, se cierra. Cada intento
// (también los saltados por breaker abierto) queda en `attempts` para el ledger. Los errores se
// reducen a un código estable: el texto del proveedor no sale de acá.
import CircuitBreaker from "opossum";
import type { NotificationProvider, OutboundMessage } from "./provider";

export type AttemptErrorCode = "BREAKER_OPEN" | "TIMEOUT" | "PROVIDER_ERROR";

export interface Attempt {
  readonly provider: string;
  readonly ok: boolean;
  readonly errorCode?: AttemptErrorCode;
}

export interface SendResult {
  /** Proveedor que entregó, o `undefined` si todos fallaron. */
  readonly deliveredBy: string | undefined;
  readonly attempts: readonly Attempt[];
}

export interface BreakerOptions {
  readonly timeoutMs: number;
  readonly errorThresholdPercentage: number;
  readonly volumeThreshold: number;
  readonly resetTimeoutMs: number;
}

function codeOf(e: unknown): AttemptErrorCode {
  if (typeof e === "object" && e !== null && "code" in e) {
    if (e.code === "EOPENBREAKER") return "BREAKER_OPEN";
    if (e.code === "ETIMEDOUT") return "TIMEOUT";
  }
  return "PROVIDER_ERROR";
}

export class FailoverSender {
  private readonly breakers = new Map<string, CircuitBreaker<[OutboundMessage], void>>();

  constructor(
    private readonly chain: readonly NotificationProvider[],
    options: BreakerOptions,
  ) {
    for (const provider of chain) {
      const breaker = new CircuitBreaker<[OutboundMessage], void>(
        (m: OutboundMessage) => provider.send(m),
        {
          timeout: options.timeoutMs,
          errorThresholdPercentage: options.errorThresholdPercentage,
          volumeThreshold: options.volumeThreshold,
          resetTimeout: options.resetTimeoutMs,
          name: provider.name,
        },
      );
      // `opossum` es un EventEmitter: sin listener, 'error' no se propaga pero se deja explícito.
      breaker.on("open", () => undefined);
      this.breakers.set(provider.name, breaker);
    }
  }

  get providerNames(): readonly string[] {
    return this.chain.map((p) => p.name);
  }

  /** Estado del circuito de un proveedor (`closed` | `open` | `halfOpen`), para tests y métricas. */
  stateOf(name: string): "closed" | "open" | "halfOpen" | "unknown" {
    const b = this.breakers.get(name);
    if (b === undefined) return "unknown";
    return b.opened ? "open" : b.halfOpen ? "halfOpen" : "closed";
  }

  async send(message: OutboundMessage): Promise<SendResult> {
    const attempts: Attempt[] = [];
    for (const provider of this.chain) {
      const breaker = this.breakers.get(provider.name);
      if (breaker === undefined) continue;
      try {
        await breaker.fire(message);
        attempts.push({ provider: provider.name, ok: true });
        return { deliveredBy: provider.name, attempts };
      } catch (e) {
        attempts.push({ provider: provider.name, ok: false, errorCode: codeOf(e) });
      }
    }
    return { deliveredBy: undefined, attempts };
  }

  /** Libera los timers de los breakers (cierre de la app y tests). */
  shutdown(): void {
    for (const b of this.breakers.values()) b.shutdown();
  }
}
