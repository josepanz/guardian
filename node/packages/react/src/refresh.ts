// Refresh single-flight, también entre pestañas. Patrón: coordinador con exclusión mutua por
// `navigator.locks` (una sola pestaña refresca; las demás esperan el lock y, al entrar, ven que
// otra ya lo hizo). Sin Web Locks (Safari viejo, contextos inseguros) cae a un respaldo con un
// marcador de última renovación en `localStorage` (solo un timestamp, nunca un token): sin
// exclusión estricta, pero evita la tormenta de refresh entre pestañas. El refresh token vive en
// una cookie HttpOnly: nada de esto toca tokens.
export interface LockManagerLike {
  request<T>(name: string, callback: () => Promise<T>): Promise<T>;
}

export interface RefreshCoordinatorOptions {
  /** Hace la renovación real (POST al BFF); `true` si la sesión se renovó. */
  readonly refresh: () => Promise<boolean>;
  readonly lockName?: string;
  /** `navigator.locks`; `null` fuerza el respaldo; `undefined` lo detecta. */
  readonly locks?: LockManagerLike | null;
  /** Para el marcador entre pestañas del respaldo. */
  readonly storage?: Pick<Storage, "getItem" | "setItem"> | null;
  readonly now?: () => number;
  /** Ventana en la que una renovación ajena cuenta como "ya refrescado" (default 5 s). */
  readonly leaseMs?: number;
}

const MARK = "guardian:lastRefresh";

function detectLocks(): LockManagerLike | null {
  const nav: { locks?: LockManagerLike } | undefined =
    typeof navigator === "undefined" ? undefined : navigator;
  return nav?.locks ?? null;
}

export class RefreshCoordinator {
  #inflight: Promise<boolean> | undefined;
  readonly #locks: LockManagerLike | null;

  constructor(private readonly o: RefreshCoordinatorOptions) {
    this.#locks = o.locks === undefined ? detectLocks() : o.locks;
  }

  get usesLocks(): boolean {
    return this.#locks !== null;
  }

  /** N llamadas concurrentes comparten UNA renovación. */
  refresh(): Promise<boolean> {
    this.#inflight ??= this.#run().finally(() => {
      this.#inflight = undefined;
    });
    return this.#inflight;
  }

  #now(): number {
    return (this.o.now ?? Date.now)();
  }

  #mark(): number {
    return Number(this.o.storage?.getItem(MARK) ?? "0");
  }

  async #renew(startedAt: number): Promise<boolean> {
    // Otra pestaña renovó mientras esperábamos: la sesión ya está fresca.
    const mark = this.#mark();
    if (mark > 0 && mark >= startedAt - (this.o.leaseMs ?? 5000)) return true;
    const ok = await this.o.refresh();
    if (ok) this.o.storage?.setItem(MARK, String(this.#now()));
    return ok;
  }

  async #run(): Promise<boolean> {
    const startedAt = this.#now();
    if (this.#locks === null) return this.#renew(startedAt);
    return this.#locks.request(this.o.lockName ?? "guardian:refresh", () => this.#renew(startedAt));
  }
}
