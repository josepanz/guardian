// Consumidor del feed de revocaciones (spec/CREDENTIAL-VERIFY.md §8). Patrón: observer con dos
// transportes — push por SSE (`.../revocations/stream`) y polling de respaldo (`?since=<seq>`).
// Cada evento invalida por `kid` y por `clientId` las cachés registradas, así una credencial revocada
// deja de servirse en cuanto llega el evento. El stream se reanuda con `Last-Event-ID` y reconecta
// con backoff exponencial con jitter; mientras NO esté conectado, el polling cubre el hueco, y al
// (re)conectar se hace una pasada para no perder lo ocurrido entre medio. Si el feed falla NO se sirve
// de caché más allá del TTL (<= 60 s): el TTL corto es el límite duro.
import {
  assertSecureUrl,
  isRecord,
  requestJson,
  resolveHeaders,
  type FetchLike,
  type HeadersInput,
  type HttpOptions,
} from "./http.js";
import type { Invalidatable } from "./cache.js";

export interface RevocationFeedOptions extends HttpOptions {
  /** URL del feed de polling (`.../v1/credentials/revocations`). */
  readonly feedUrl: string;
  /** URL del push SSE (`.../v1/credentials/revocations/stream`). Sin ella, solo polling. */
  readonly streamUrl?: string;
  readonly validatorAuth: HeadersInput;
  readonly targets: readonly Invalidatable[];
  /** Posición inicial (default 0 = desde el principio). */
  readonly since?: number;
  /** Intervalo del polling (default 5000 ms). Con SSE solo corre mientras no hay stream. */
  readonly intervalMs?: number;
  /** Backoff de reconexión del stream: `min(maxMs, baseMs * 2^n)` con jitter ±20 % (1 s / 30 s). */
  readonly backoff?: { readonly baseMs?: number; readonly maxMs?: number };
  /** Si el stream no entrega nada (ni latidos) en este tiempo, se reconecta (default 60000 ms). */
  readonly idleTimeoutMs?: number;
  /** Se invoca ante un fallo de polling o de stream (sin secretos); por defecto se ignora. */
  readonly onError?: (e: unknown) => void;
  /** Pruebas: aleatoriedad del jitter y espera de la reconexión. */
  readonly random?: () => number;
  readonly sleep?: (ms: number, signal: AbortSignal) => Promise<void>;
}

const PAGE = 500;

const abortableSleep = (ms: number, signal: AbortSignal): Promise<void> =>
  new Promise((resolve) => {
    if (signal.aborted) {
      resolve();
      return;
    }
    const done = (): void => {
      clearTimeout(timer);
      signal.removeEventListener("abort", done);
      resolve();
    };
    const timer = setTimeout(done, ms);
    signal.addEventListener("abort", done);
  });

/** Parseo incremental de SSE: acumula texto y entrega eventos completos (separados por línea vacía). */
export class SseParser {
  #buffer = "";

  push(chunk: string): { event: string; data: string; id: string | undefined }[] {
    this.#buffer += chunk;
    const out: { event: string; data: string; id: string | undefined }[] = [];
    const blocks = this.#buffer.split(/\r\n\r\n|\n\n|\r\r/);
    this.#buffer = blocks.pop() ?? "";
    for (const block of blocks) {
      let event = "message";
      let id: string | undefined;
      const data: string[] = [];
      for (const line of block.split(/\r\n|\n|\r/)) {
        if (line === "" || line.startsWith(":")) continue; // latido o comentario
        const colon = line.indexOf(":");
        const field = colon < 0 ? line : line.slice(0, colon);
        const value = colon < 0 ? "" : line.slice(colon + 1).replace(/^ /, "");
        if (field === "event") event = value;
        else if (field === "data") data.push(value);
        else if (field === "id") id = value;
      }
      if (data.length > 0 || event !== "message") out.push({ event, data: data.join("\n"), id });
    }
    return out;
  }
}

export class RevocationFeed {
  #since: number;
  #timer: ReturnType<typeof setInterval> | undefined;
  #polling = false;
  #connected = false;
  #stop: AbortController | undefined;
  #loop: Promise<void> | undefined;

  constructor(private readonly o: RevocationFeedOptions) {
    assertSecureUrl(o.feedUrl, o.allowInsecureHttp);
    if (o.streamUrl !== undefined) assertSecureUrl(o.streamUrl, o.allowInsecureHttp);
    this.#since = o.since ?? 0;
  }

  get position(): number {
    return this.#since;
  }

  /** `true` mientras el stream SSE está conectado (el polling se suspende). */
  get streaming(): boolean {
    return this.#connected;
  }

  #apply(ev: Record<string, unknown>): void {
    for (const tag of [ev.kid, ev.clientId]) {
      if (typeof tag === "string") for (const t of this.o.targets) t.invalidate(tag);
    }
    if (typeof ev.seq === "number" && ev.seq > this.#since) this.#since = ev.seq;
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
        this.#apply(ev);
        applied += 1;
      }
      if (res.body.events.length < PAGE) return applied;
    }
  }

  /** Inicia el feed (polling de respaldo y, con `streamUrl`, el push); `stop()` lo detiene. */
  start(): void {
    if (this.#timer !== undefined) return;
    this.#timer = setInterval(() => {
      if (this.#polling || this.#connected) return;
      this.#polling = true;
      this.pollOnce()
        .catch((e: unknown) => this.o.onError?.(e))
        .finally(() => {
          this.#polling = false;
        });
    }, this.o.intervalMs ?? 5000);
    this.#timer.unref();
    if (this.o.streamUrl !== undefined) {
      this.#stop = new AbortController();
      this.#loop = this.#streamLoop(this.o.streamUrl, this.#stop.signal);
    }
  }

  /** Detiene el polling y el stream (no espera: ver `stopped()`). */
  stop(): void {
    if (this.#timer !== undefined) clearInterval(this.#timer);
    this.#timer = undefined;
    this.#stop?.abort();
    this.#stop = undefined;
    this.#connected = false;
  }

  /** Resuelve cuando el bucle del stream terminó (tras `stop()`); sirve para cerrar sin fugas. */
  async stopped(): Promise<void> {
    await this.#loop;
    this.#loop = undefined;
  }

  #delay(attempt: number): number {
    const base = this.o.backoff?.baseMs ?? 1000;
    const max = this.o.backoff?.maxMs ?? 30_000;
    const jitter = 1 + ((this.o.random ?? Math.random)() * 0.4 - 0.2);
    return Math.round(Math.min(max, base * 2 ** attempt) * jitter);
  }

  async #streamLoop(url: string, signal: AbortSignal): Promise<void> {
    const sleep = this.o.sleep ?? abortableSleep;
    let attempt = 0;
    const stopped = (): boolean => signal.aborted; // lo cambia `stop()` mientras se espera
    while (!stopped()) {
      try {
        await this.#connect(url, signal, () => {
          attempt = 0;
        });
      } catch (e) {
        if (!stopped()) this.o.onError?.(e);
      }
      this.#connected = false;
      if (stopped()) break;
      await sleep(this.#delay(attempt), signal);
      attempt += 1;
    }
  }

  async #connect(url: string, signal: AbortSignal, onConnected: () => void): Promise<void> {
    const doFetch: FetchLike = this.o.fetch ?? ((u, i) => fetch(u, i));
    const conn = new AbortController();
    const abort = (): void => {
      conn.abort();
    };
    signal.addEventListener("abort", abort);
    let idle: ReturnType<typeof setTimeout> | undefined;
    const rearm = (): void => {
      clearTimeout(idle);
      idle = setTimeout(abort, this.o.idleTimeoutMs ?? 60_000);
    };
    try {
      rearm();
      const res = await doFetch(url, {
        method: "GET",
        headers: {
          ...(await resolveHeaders(this.o.validatorAuth)),
          accept: "text/event-stream",
          ...(this.#since > 0 ? { "last-event-id": String(this.#since) } : {}),
        },
        redirect: "error",
        signal: conn.signal,
      });
      if (res.status !== 200 || res.body === null) {
        await res.body?.cancel().catch(() => undefined);
        throw new Error("STREAM_BAD_STATUS");
      }
      this.#connected = true;
      onConnected();
      // Cubre lo ocurrido entre el último evento y la conexión (el push solo trae lo nuevo).
      await this.pollOnce().catch((e: unknown) => this.o.onError?.(e));
      const reader = res.body.getReader();
      const decoder = new TextDecoder();
      const parser = new SseParser();
      for (;;) {
        const chunk: unknown = await reader.read();
        if (!isRecord(chunk) || chunk.done === true || !(chunk.value instanceof Uint8Array)) return;
        rearm();
        for (const ev of parser.push(decoder.decode(chunk.value, { stream: true }))) {
          if (ev.event === "reconnect") {
            await reader.cancel().catch(() => undefined);
            return;
          }
          if (ev.event !== "revocation") continue;
          try {
            const data: unknown = JSON.parse(ev.data);
            if (isRecord(data)) this.#apply(data);
          } catch {
            // evento mal formado: se ignora; el polling de respaldo lo corrige
          }
        }
      }
    } finally {
      clearTimeout(idle);
      signal.removeEventListener("abort", abort);
      conn.abort();
    }
  }
}
