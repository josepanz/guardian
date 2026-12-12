// Verificador remoto falso (integrador) para los tests: un servidor HTTP local efímero que
// verifica la firma GRS-1 del pedido y responde `{subject, claims}` firmado con la clave de vuelta.
// `mode` fuerza los casos negativos (respuesta alterada, sin nonce ligado, fuera de skew, sin firma,
// 500, demora).
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { signRequest, verifyRequestSignature } from "@josepanz/guardian-core";
import {
  REQUEST_KID,
  RESPONSE_KID,
  REQUEST_NONCE_HEADER,
  directionKey,
} from "../../src/modules/identity/sources/remote-verifier.source";

export type VerifierMode =
  | "ok"
  | "tamper-body"
  | "wrong-nonce"
  | "stale"
  | "no-signature"
  | "request-key-as-response"
  | "error500"
  | "reject"
  | "slow";

export interface FakeVerifier {
  url: string;
  hostPort: string;
  mode: VerifierMode;
  readonly seen: { verified: boolean; body: Record<string, unknown> }[];
  close(): Promise<void>;
}

export async function startFakeVerifier(
  shared: Buffer,
  users: Readonly<
    Record<string, { password: string; subject: string; claims: Record<string, unknown> }>
  >,
  clock: () => number,
): Promise<FakeVerifier> {
  const requestKey = directionKey(shared, "request");
  const responseKey = directionKey(shared, "response");
  const state: FakeVerifier = {
    url: "",
    hostPort: "",
    mode: "ok",
    seen: [],
    close: () => Promise.resolve(),
  };
  const server: Server = createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c));
    req.on("end", () => {
      const body = Buffer.concat(chunks);
      const target = req.url ?? "/";
      let parsed: Record<string, unknown> = {};
      try {
        parsed = JSON.parse(body.toString("utf8")) as Record<string, unknown>;
      } catch {
        parsed = {};
      }
      let verified = false;
      let nonce = "";
      try {
        const out = verifyRequestSignature({
          request: {
            method: req.method ?? "POST",
            target,
            headers: [
              ["host", String(req.headers.host)],
              ["content-type", String(req.headers["content-type"])],
            ],
            body,
          },
          authorization: String(req.headers.authorization),
          keys: (kid) => (kid === REQUEST_KID ? { alg: "hmac", key: requestKey } : undefined),
          now: clock(),
        });
        verified = true;
        nonce = out.nonce;
      } catch {
        verified = false;
      }
      state.seen.push({ verified, body: parsed });
      if (!verified) {
        res.writeHead(401).end();
        return;
      }
      const user = Object.hasOwn(users, String(parsed.email))
        ? users[String(parsed.email)]
        : undefined;
      if (state.mode === "error500") {
        res.writeHead(500).end();
        return;
      }
      if (user === undefined || user.password !== parsed.password || state.mode === "reject") {
        res.writeHead(401).end();
        return;
      }
      const respond = (): void => {
        const payload = Buffer.from(JSON.stringify({ subject: user.subject, claims: user.claims }));
        const echoed = state.mode === "wrong-nonce" ? "nonce-de-otro-pedido" : nonce;
        const signed = signRequest({
          kid: RESPONSE_KID,
          key: {
            alg: "hmac",
            key: state.mode === "request-key-as-response" ? requestKey : responseKey,
          },
          request: {
            method: "POST",
            target,
            headers: [
              ["host", String(req.headers.host)],
              ["content-type", "application/json"],
              [REQUEST_NONCE_HEADER, echoed],
            ],
            body: payload,
          },
          signedHeaders: ["host", "content-type", REQUEST_NONCE_HEADER],
          ts: state.mode === "stale" ? clock() - 3600 : clock(),
        });
        const sent =
          state.mode === "tamper-body"
            ? Buffer.from(JSON.stringify({ subject: "otro-sujeto", claims: user.claims }))
            : payload;
        res.writeHead(200, {
          "Content-Type": "application/json",
          [REQUEST_NONCE_HEADER]: echoed,
          ...(state.mode === "no-signature" ? {} : { Authorization: signed.authorization }),
        });
        res.end(sent);
      };
      if (state.mode === "slow") setTimeout(respond, 1500);
      else respond();
    });
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  state.hostPort = `127.0.0.1:${String((server.address() as AddressInfo).port)}`;
  state.url = `http://${state.hostPort}/verify`;
  state.close = () =>
    new Promise<void>((resolve) => {
      server.close(() => {
        resolve();
      });
      server.closeAllConnections();
    });
  return state;
}
