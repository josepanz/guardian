// Feed de revocaciones por SSE (CREDENTIAL-VERIFY §8): eventos que invalidan, reanudación con
// Last-Event-ID, reconexión con backoff exponencial, polling de respaldo mientras no hay stream,
// pasada de polling al conectar, `reconnect`, latidos, estado no-200 y parser. Sin red real: `fetch`
// inyectado con un `ReadableStream` controlado por el test.
import { describe, expect, it } from "vitest";
import { RevocationFeed, SseParser, type FetchLike } from "../src/index.js";

const enc = new TextEncoder();
const FEED = "https://auth.example.com/v1/credentials/revocations";
const STREAM = `${FEED}/stream`;

interface Conn {
  readonly headers: Record<string, string>;
  push(text: string): void;
  end(): void;
}

/** Fetch falso: el stream de cada conexión lo maneja el test; el polling responde `pollEvents`. */
function fakeServer() {
  const conns: Conn[] = [];
  const polls: string[] = [];
  let pollEvents: unknown[] = [];
  let streamStatus = 200;
  const fetch: FetchLike = (url, init) => {
    const headers = (init?.headers ?? {}) as Record<string, string>;
    if (url.startsWith(STREAM)) {
      if (streamStatus !== 200)
        return Promise.resolve(new Response(null, { status: streamStatus }));
      let controller!: ReadableStreamDefaultController<Uint8Array>;
      const body = new ReadableStream<Uint8Array>({
        start: (c) => {
          controller = c;
        },
      });
      conns.push({
        headers,
        push: (t) => {
          controller.enqueue(enc.encode(t));
        },
        end: () => {
          controller.close();
        },
      });
      init?.signal?.addEventListener("abort", () => {
        try {
          controller.close();
        } catch {
          // ya cerrado
        }
      });
      return Promise.resolve(new Response(body, { status: 200 }));
    }
    polls.push(url);
    return Promise.resolve(new Response(JSON.stringify({ events: pollEvents }), { status: 200 }));
  };
  const until = async (cond: () => boolean): Promise<void> => {
    while (!cond()) await new Promise<void>((r) => setTimeout(r, 1));
  };
  return {
    fetch,
    conns,
    polls,
    until,
    setPoll: (e: unknown[]) => {
      pollEvents = e;
    },
    setStreamStatus: (n: number) => {
      streamStatus = n;
    },
  };
}

const evt = (seq: number, kid: string | null, clientId = "c1"): string =>
  `id: ${String(seq)}\nevent: revocation\ndata: ${JSON.stringify({ seq, type: "credential.revoked", clientId, kid })}\n\n`;

function setup(over: Partial<ConstructorParameters<typeof RevocationFeed>[0]> = {}) {
  const srv = fakeServer();
  const seen: string[] = [];
  const sleeps: number[] = [];
  const errors: unknown[] = [];
  const feed = new RevocationFeed({
    feedUrl: FEED,
    streamUrl: STREAM,
    validatorAuth: { authorization: "Bearer rs" },
    targets: [{ invalidate: (t) => seen.push(t) }],
    fetch: srv.fetch,
    intervalMs: 3_600_000,
    random: () => 0.5, // jitter neutro
    sleep: (ms) => {
      sleeps.push(ms);
      return new Promise((r) => setTimeout(r, 2)); // casi sin espera, pero cede el turno
    },
    onError: (e) => errors.push(e),
    ...over,
  });
  return { srv, seen, sleeps, errors, feed };
}

describe("RevocationFeed por SSE", () => {
  it("invalida por kid y clientId con cada evento y avanza la posición", async () => {
    const { srv, seen, feed } = setup();
    feed.start();
    await srv.until(() => srv.conns.length === 1);
    await srv.until(() => srv.polls.length === 1); // pasada de polling al conectar
    srv.conns[0]?.push(evt(5, "kid-a"));
    await srv.until(() => seen.includes("kid-a"));
    expect(seen).toContain("c1");
    expect(feed.position).toBe(5);
    expect(feed.streaming).toBe(true);
    feed.stop();
    await feed.stopped();
    expect(feed.streaming).toBe(false);
  });

  it("reanuda con Last-Event-ID tras un corte y respeta el backoff exponencial", async () => {
    const { srv, sleeps, feed } = setup({ since: 0 });
    feed.start();
    await srv.until(() => srv.conns.length === 1);
    expect(srv.conns[0]?.headers["last-event-id"]).toBeUndefined(); // primera conexión: desde ahora
    srv.conns[0]?.push(evt(7, "k"));
    await srv.until(() => feed.position === 7);
    srv.conns[0]?.end(); // corte
    await srv.until(() => srv.conns.length === 2);
    expect(srv.conns[1]?.headers["last-event-id"]).toBe("7");
    expect(srv.conns[1]?.headers.accept).toBe("text/event-stream");
    expect(srv.conns[1]?.headers.authorization).toBe("Bearer rs");
    expect(sleeps[0]).toBe(1000); // base con jitter neutro
    feed.stop();
    await feed.stopped();
  });

  it("el backoff crece 1s, 2s, 4s... con tope y jitter de ±20 %", async () => {
    const lows = setup({ random: () => 0, backoff: { baseMs: 1000, maxMs: 5000 } });
    lows.srv.setStreamStatus(503);
    lows.feed.start();
    await lows.srv.until(() => lows.sleeps.length >= 5);
    lows.feed.stop();
    await lows.feed.stopped();
    // jitter mínimo (0.8): 800, 1600, 3200, 4000 (tope 5000 * 0.8), 4000
    expect(lows.sleeps.slice(0, 5)).toEqual([800, 1600, 3200, 4000, 4000]);
    expect(lows.errors.length).toBeGreaterThanOrEqual(5);
    const highs = setup({
      random: () => 1 - Number.EPSILON,
      backoff: { baseMs: 1000, maxMs: 30000 },
    });
    highs.srv.setStreamStatus(500);
    highs.feed.start();
    await highs.srv.until(() => highs.sleeps.length >= 2);
    highs.feed.stop();
    await highs.feed.stopped();
    expect(highs.sleeps[0]).toBe(1200);
    expect(highs.sleeps[1]).toBe(2400);
  });

  it("una conexión exitosa reinicia el contador de backoff", async () => {
    const { srv, sleeps, feed } = setup({ random: () => 0.5 });
    srv.setStreamStatus(500);
    feed.start();
    await srv.until(() => sleeps.length >= 2);
    expect(sleeps.slice(0, 2)).toEqual([1000, 2000]);
    srv.setStreamStatus(200);
    await srv.until(() => srv.conns.length === 1);
    await srv.until(() => feed.streaming);
    const mark = sleeps.length;
    srv.conns[0]?.end();
    await srv.until(() => sleeps.length > mark);
    expect(sleeps[mark]).toBe(1000); // volvió a la base tras conectar
    feed.stop();
    await feed.stopped();
  });

  it("el polling de respaldo corre mientras no hay stream y se suspende con él conectado", async () => {
    const { srv, seen, feed } = setup({ intervalMs: 10 });
    srv.setStreamStatus(503);
    srv.setPoll([{ seq: 3, kid: "por-polling", clientId: "c2" }]);
    feed.start();
    await srv.until(() => seen.includes("por-polling"));
    expect(feed.streaming).toBe(false);
    srv.setStreamStatus(200);
    await srv.until(() => srv.conns.length === 1);
    await srv.until(() => feed.streaming);
    const before = srv.polls.length;
    await new Promise((r) => setTimeout(r, 60)); // varios intervalos con el stream conectado
    expect(srv.polls.length).toBe(before);
    feed.stop();
    await feed.stopped();
  });

  it("al conectar cubre el hueco con una pasada de polling", async () => {
    const { srv, seen, feed } = setup();
    srv.setPoll([{ seq: 9, kid: "perdido", clientId: "c9" }]);
    feed.start();
    await srv.until(() => seen.includes("perdido"));
    expect(feed.position).toBe(9);
    feed.stop();
    await feed.stopped();
  });

  it("event: reconnect cierra y reconecta; latidos, ids viejos y datos rotos se ignoran", async () => {
    const { srv, seen, feed } = setup();
    feed.start();
    await srv.until(() => srv.conns.length === 1);
    const c = srv.conns[0];
    c?.push(": ping\n\n");
    c?.push(evt(4, "k4"));
    c?.push("id: 5\nevent: revocation\ndata: {no es json\n\n");
    c?.push("event: otro\ndata: {}\n\n");
    c?.push(evt(4, "k4-repetido")); // mismo seq: ya aplicado
    c?.push("event: reconnect\ndata: {}\n\n");
    await srv.until(() => srv.conns.length === 2);
    expect(seen).toContain("k4");
    expect(srv.conns[1]?.headers["last-event-id"]).toBe("4");
    feed.stop();
    await feed.stopped();
  });

  it("un evento partido en varios chunks se reensambla", async () => {
    const { srv, seen, feed } = setup();
    feed.start();
    await srv.until(() => srv.conns.length === 1);
    const whole = evt(11, "partido");
    srv.conns[0]?.push(whole.slice(0, 20));
    srv.conns[0]?.push(whole.slice(20));
    await srv.until(() => seen.includes("partido"));
    feed.stop();
    await feed.stopped();
  });

  it("el stream mudo (sin latidos) se reconecta por idle timeout", async () => {
    const { srv, feed } = setup({ idleTimeoutMs: 30 });
    feed.start();
    await srv.until(() => srv.conns.length === 2);
    feed.stop();
    await feed.stopped();
  });

  it("exige https en streamUrl y stop() es idempotente", async () => {
    expect(
      () =>
        new RevocationFeed({
          feedUrl: FEED,
          streamUrl: "http://auth.example.com/s",
          validatorAuth: {},
          targets: [],
        }),
    ).toThrow("INSECURE_URL");
    const { feed } = setup();
    feed.stop();
    feed.stop();
    await feed.stopped();
  });
});

describe("SseParser", () => {
  it("separa eventos con LF, CRLF y CR, une líneas data y conserva el id", () => {
    const p = new SseParser();
    expect(p.push("id: 1\nevent: a\ndata: x\ndata: y\n\n")).toEqual([
      { event: "a", data: "x\ny", id: "1" },
    ]);
    expect(p.push("data: z\r\n\r\n")).toEqual([{ event: "message", data: "z", id: undefined }]);
    expect(p.push("data: parc")).toEqual([]);
    expect(p.push("ial\n\n")).toEqual([{ event: "message", data: "parcial", id: undefined }]);
    expect(p.push(": solo un latido\n\n")).toEqual([]);
  });
});
