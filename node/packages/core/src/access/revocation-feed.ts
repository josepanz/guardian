// Consumidor del feed de revocaciones (`GET /v1/credentials/revocations?since=<seq>`). Patrón:
// observer por polling (el respaldo documentado del push SSE): cada evento invalida por `kid` y por
// `clientId` las cachés registradas, así una key revocada deja de servirse en <= 1 intervalo. Si el
// feed falla NO se sirve de caché más allá del TTL (<= 60 s): el TTL corto es el límite duro.
import {
  isRecord,
  requestJson,
  resolveHeaders,
  type HeadersInput,
  type HttpOptions,
  assertSecureUrl,
} from "./http.js";
import type { Invalidatable } from "./cache.js";

export interface RevocationFeedOptions extends HttpOptions {
  /** URL del feed (`.../v1/credentials/revocations`). */
  readonly feedUrl: string;
  readonly validatorAuth: HeadersInput;
  readonly targets: readonly Invalidatable[];
  /** Posición inicial (default 0 = desde el principio). */
  readonly since?: number;
  /** Intervalo de `start()` (default 5000 ms). */
  readonly intervalMs?: number;
  /** Se invoca ante un fallo de polling (sin secretos); por defecto se ignora. */
  readonly onError?: (e: unknown) => void;
}

export class RevocationFeed {
  #since: number;
  #timer: ReturnType<typeof setInterval> | undefined;
  #running = false;

  constructor(private readonly o: RevocationFeedOptions) {
    assertSecureUrl(o.feedUrl, o.allowInsecureHttp);
    this.#since = o.since ?? 0;
  }

  get position(): number {
    return this.#since;
  }

  /** Una pasada del feed (con paginación hasta vaciarlo); devuelve cuántos eventos aplicó. */
  async pollOnce(): Promise<number> {
    let applied = 0;
    for (;;) {
      const url = new URL(this.o.feedUrl);
      url.searchParams.set("since", String(this.#since));
      const res = await requestJson(
        url.toString(),
        {
          method: "GET",
          headers: { ...(await resolveHeaders(this.o.validatorAuth)), accept: "application/json" },
        },
        this.o,
        "FEED_UNAVAILABLE",
      );
      if (res.status !== 200 || !isRecord(res.body) || !Array.isArray(res.body.events)) {
        throw new Error("FEED_BAD_RESPONSE");
      }
      for (const ev of res.body.events) {
        if (!isRecord(ev)) continue;
        for (const tag of [ev.kid, ev.clientId]) {
          if (typeof tag === "string") for (const t of this.o.targets) t.invalidate(tag);
        }
        if (typeof ev.seq === "number" && ev.seq > this.#since) this.#since = ev.seq;
        applied += 1;
      }
      if (res.body.events.length < 500) return applied;
    }
  }

  /** Inicia el polling periódico (timer `unref`; hay que llamar a `stop()` al cerrar). */
  start(): void {
    if (this.#timer !== undefined) return;
    this.#timer = setInterval(() => {
      if (this.#running) return;
      this.#running = true;
      this.pollOnce()
        .catch((e: unknown) => this.o.onError?.(e))
        .finally(() => {
          this.#running = false;
        });
    }, this.o.intervalMs ?? 5000);
    this.#timer.unref();
  }

  stop(): void {
    if (this.#timer !== undefined) clearInterval(this.#timer);
    this.#timer = undefined;
  }
}
