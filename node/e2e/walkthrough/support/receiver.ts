// Receptor HTTP local (127.0.0.1:4010) de webhooks de guardian para el recorrido: valida la firma
// GRS-1 (HMAC-SHA256, ver docs/guide/14-eventos-webhooks.md §14.9) y responde 204, o un error si se le
// pide. Se levanta DENTRO del test y se cierra al terminar. La demo lo permite con
// OUTBOUND_ALLOWED_HOSTS=127.0.0.1:4010 y OUTBOUND_ALLOW_PRIVATE_CIDRS=127.0.0.0/8.
import { createHash, createHmac, timingSafeEqual } from "node:crypto";
import { createServer, type Server } from "node:http";

export const RECEIVER_PORT = 4010;
export const RECEIVER_URL = `http://127.0.0.1:${String(RECEIVER_PORT)}/hooks/walk`;

const REQUIRED = [
  "host",
  "content-type",
  "guardian-event-id",
  "guardian-event-type",
  "guardian-delivery-attempt",
];

export interface Received {
  readonly type: string;
  readonly id: string;
  readonly kid: string;
  /** Motivo del rechazo de la firma o `undefined` si era válida. */
  readonly verdict: string | undefined;
  readonly status: number;
}

export interface Receiver {
  readonly received: Received[];
  /** Claves HMAC (base64url) por `kid`: se registran al crear o rotar el webhook. */
  readonly keys: Map<string, string>;
  /** Estado con el que responde (204 por defecto; 500 simula un receptor caído). */
  respondWith: number;
  close: () => Promise<void>;
}

function verify(
  keys: Map<string, string>,
  method: string,
  path: string,
  headers: Record<string, string | undefined>,
  body: Buffer,
): { kid: string; verdict: string | undefined } {
  const m = /^GRS1-HMAC-SHA256 kid=([^,]+),ts=(\d+),nonce=([^,]+),headers=([^,]+),sig=(.+)$/.exec(
    headers.authorization ?? "",
  );
  if (m === null) return { kid: "", verdict: "AUTHORIZATION" };
  const [, kid = "", ts = "0", nonce = "", list = "", sig = ""] = m;
  const keyText = keys.get(kid);
  if (keyText === undefined) return { kid, verdict: "UNKNOWN_KID" };
  const names = list.split(";");
  if (!REQUIRED.every((n) => names.includes(n))) return { kid, verdict: "HEADERS_NOT_SIGNED" };
  if (Math.abs(Date.now() / 1000 - Number(ts)) > 300) return { kid, verdict: "CLOCK" };
  const lines = names.map((n) => `${n}:${(headers[n] ?? "").trim()}`);
  const canonical = [
    "GRS1",
    method,
    path,
    "",
    lines.join("\n"),
    ts,
    nonce,
    createHash("sha256").update(body).digest("hex"),
  ].join("\n");
  const expected = createHmac("sha256", Buffer.from(keyText, "base64url"))
    .update(canonical, "utf8")
    .digest();
  const given = Buffer.from(sig, "base64url");
  if (given.length !== expected.length || !timingSafeEqual(given, expected)) {
    return { kid, verdict: "SIGNATURE" };
  }
  return { kid, verdict: undefined };
}

export async function startReceiver(): Promise<Receiver> {
  const received: Received[] = [];
  const keys = new Map<string, string>();
  const state = { respondWith: 204 };
  const server: Server = createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c));
    req.on("end", () => {
      const body = Buffer.concat(chunks);
      const headers: Record<string, string | undefined> = {};
      for (const [k, v] of Object.entries(req.headers)) {
        headers[k] = Array.isArray(v) ? v.join(",") : v;
      }
      const { kid, verdict } = verify(
        keys,
        req.method ?? "",
        (req.url ?? "/").split("?")[0] ?? "/",
        headers,
        body,
      );
      const status = verdict === undefined ? state.respondWith : 401;
      received.push({
        type: headers["guardian-event-type"] ?? "",
        id: headers["guardian-event-id"] ?? "",
        kid,
        verdict,
        status,
      });
      res.writeHead(status).end();
    });
  });
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(RECEIVER_PORT, "127.0.0.1", resolve);
  });
  return {
    received,
    keys,
    get respondWith() {
      return state.respondWith;
    },
    set respondWith(v: number) {
      state.respondWith = v;
    },
    close: () =>
      new Promise<void>((resolve) => {
        server.closeAllConnections();
        server.close(() => {
          resolve();
        });
      }),
  };
}
