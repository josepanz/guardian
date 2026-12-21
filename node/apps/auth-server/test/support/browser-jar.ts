// Simula la parte de «navegador» que el binding de la interacción necesita (oleada 20d): guarda las
// cookies `__Secure-gd_ix_*` que fija el servidor y las reenvía SOLO en las requests de esa
// interacción (el nombre de la cookie sale del id, igual que en un navegador real que las envía por
// nombre). Se registra por `setupFiles`, así los tests de login existentes no cambian. Para probar el
// caso hostil (otro navegador o sin cookie) usar `withoutBrowserJar(req)` y `.set("Cookie", ...)`.
import request from "supertest";
import { interactionCookieName } from "../../src/modules/interaction/interaction-binding";

const PREFIX = "__Secure-gd_ix_";
const jar = new Map<string, string>();
const OPT_OUT = Symbol("noBrowserJar");

type AnyReq = request.Test & Record<string | symbol, unknown>;

/** La request no usa ni alimenta el jar: es «otro navegador». */
export function withoutBrowserJar<T extends request.Test>(req: T): T {
  (req as unknown as AnyReq)[OPT_OUT] = true;
  return req;
}

/** Valor de la cookie de binding que el «navegador» tiene para esa interacción (o `undefined`). */
export const browserCookieFor = (interactionId: string): string | undefined => {
  const name = interactionCookieName(interactionId);
  const value = jar.get(name);
  return value === undefined ? undefined : `${name}=${value}`;
};

function interactionIdsIn(req: AnyReq): string[] {
  const ids = new Set<string>();
  const url = req.url;
  const path = /\/v1\/interactions\/([^/?#]+)/.exec(url)?.[1];
  if (path !== undefined) ids.add(decodeURIComponent(path));
  const sources = [url, ...((req._query as string[] | undefined) ?? [])];
  for (const s of sources) {
    const m = /(?:^|[?&])interaction_id=([^&#]+)/.exec(s);
    if (m?.[1] !== undefined) ids.add(decodeURIComponent(m[1]));
  }
  const qs = req.qs as Record<string, unknown> | undefined;
  if (typeof qs?.interaction_id === "string") ids.add(qs.interaction_id);
  return [...ids];
}

function remember(res: { headers?: Record<string, unknown> } | undefined): void {
  const raw = res?.headers?.["set-cookie"];
  const list = Array.isArray(raw) ? (raw as string[]) : typeof raw === "string" ? [raw] : [];
  for (const line of list) {
    if (!line.startsWith(PREFIX)) continue;
    const [pair = "", ...attrs] = line.split(";");
    const eq = pair.indexOf("=");
    const name = pair.slice(0, eq);
    const value = pair.slice(eq + 1);
    const gone = value === "" || attrs.some((a) => a.trim().toLowerCase() === "max-age=0");
    if (gone) jar.delete(name);
    else jar.set(name, value);
  }
}

const proto = request.Test.prototype as unknown as {
  end: (this: AnyReq, fn?: (err: unknown, res: never) => void) => unknown;
};
const originalEnd = proto.end;
proto.end = function patchedEnd(this: AnyReq, fn) {
  if (this[OPT_OUT] !== true) {
    const rawCookie = (this as unknown as { _header?: Record<string, unknown> })._header?.cookie;
    const own = typeof rawCookie === "string" ? rawCookie : "";
    const extra = interactionIdsIn(this)
      .map((id) => browserCookieFor(id))
      .filter((c): c is string => c !== undefined && !own.includes(c.split("=")[0] ?? ""));
    if (extra.length > 0)
      void this.set("Cookie", [own, ...extra].filter((c) => c !== "").join("; "));
  }
  const record = this[OPT_OUT] !== true;
  return originalEnd.call(this, (err, res) => {
    if (record) remember(res);
    if (fn !== undefined) fn(err, res);
  });
};
