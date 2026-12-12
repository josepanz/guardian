// Cliente SSE mínimo para los e2e (sobre `node:http`, sin dependencias). Abre el stream real contra
// un servidor que escucha en un puerto efímero, parsea los eventos y deja esperar uno concreto.
// Siempre se cierra con `close()`: un stream abierto dejaría el servidor colgado al terminar.
import { get, type ClientRequest, type IncomingMessage } from "node:http";

export interface SseEvent {
  readonly id: string | undefined;
  readonly event: string | undefined;
  readonly data: unknown;
  /** `Date.now()` del momento en que llegó (para medir latencia). */
  readonly receivedAt: number;
}

export class SseClient {
  readonly events: SseEvent[] = [];
  statusCode = 0;
  ended = false;
  private readonly waiters: (() => void)[] = [];
  private readonly req: ClientRequest;
  private res: IncomingMessage | undefined;
  private connectedResolve: (() => void) | undefined;
  readonly connected = new Promise<void>((resolve) => {
    this.connectedResolve = resolve;
  });

  constructor(url: string, headers: Readonly<Record<string, string>>) {
    this.req = get(url, { headers: { Accept: "text/event-stream", ...headers } }, (res) => {
      this.res = res;
      this.statusCode = res.statusCode ?? 0;
      if (this.statusCode !== 200) {
        res.resume();
        this.connectedResolve?.();
      }
      let buffer = "";
      res.setEncoding("utf8");
      res.on("data", (chunk: string) => {
        buffer += chunk;
        let at = buffer.indexOf("\n\n");
        while (at >= 0) {
          this.parse(buffer.slice(0, at));
          buffer = buffer.slice(at + 2);
          at = buffer.indexOf("\n\n");
        }
      });
      res.on("end", () => {
        this.ended = true;
        this.wake();
      });
      res.on("close", () => {
        this.ended = true;
        this.wake();
      });
    });
    this.req.on("error", () => {
      this.ended = true;
      this.connectedResolve?.();
      this.wake();
    });
  }

  private parse(block: string): void {
    let id: string | undefined;
    let event: string | undefined;
    const data: string[] = [];
    for (const line of block.split("\n")) {
      if (line.startsWith("retry:")) this.connectedResolve?.();
      else if (line.startsWith("id:")) id = line.slice(3).trim();
      else if (line.startsWith("event:")) event = line.slice(6).trim();
      else if (line.startsWith("data:")) data.push(line.slice(5).trim());
    }
    if (event === undefined && data.length === 0) return; // retry o comentario
    this.events.push({
      id,
      event,
      data: data.length === 0 ? undefined : JSON.parse(data.join("\n")),
      receivedAt: Date.now(),
    });
    this.wake();
  }

  private wake(): void {
    for (const w of this.waiters.splice(0)) w();
  }

  /** Espera el primer evento (desde el índice `from`) que cumpla `match`; falla si vence `timeoutMs`. */
  async waitFor(match: (e: SseEvent) => boolean, timeoutMs = 5000, from = 0): Promise<SseEvent> {
    const deadline = Date.now() + timeoutMs;
    for (;;) {
      const found = this.events.slice(from).find(match);
      if (found !== undefined) return found;
      if (this.ended) throw new Error("el stream terminó sin el evento esperado");
      const left = deadline - Date.now();
      if (left <= 0) throw new Error("timeout esperando el evento SSE");
      await new Promise<void>((resolve) => {
        const timer = setTimeout(resolve, left);
        this.waiters.push(() => {
          clearTimeout(timer);
          resolve();
        });
      });
    }
  }

  /** Espera a que el servidor cierre el stream. */
  async waitForEnd(timeoutMs = 5000): Promise<void> {
    const deadline = Date.now() + timeoutMs;
    while (!this.ended) {
      const left = deadline - Date.now();
      if (left <= 0) throw new Error("el stream no se cerró");
      await new Promise<void>((resolve) => {
        const timer = setTimeout(resolve, left);
        this.waiters.push(() => {
          clearTimeout(timer);
          resolve();
        });
      });
    }
  }

  close(): void {
    this.req.destroy();
    this.res?.destroy();
  }
}
