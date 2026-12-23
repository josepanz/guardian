// Modo "un solo servicio" (oleada 18d): el auth-server sirve también login-ui y admin-console ya
// compiladas, en el MISMO origen (patrón BFF: cookies HttpOnly y CSRF same-site, sin proxy). Es
// opt-in (`SERVE_UI=true`); apagado no monta nada y el despliegue de varias imágenes no cambia.
//
// Postura de seguridad equivalente a la de nginx (deploy/docker/nginx):
//  - CSP como CABECERA, sin `unsafe-inline` ni `unsafe-eval`, con las mismas listas de orígenes
//    (`GUARDIAN_CSP_{FONT,STYLE,IMG}_ORIGINS`); login-ui permite `frame-src 'self'` (widget del
//    captcha) y admin-console `'none'`, como sus nginx.
//  - `nosniff`, `Referrer-Policy`, COOP, COEP (`credentialless`) y Permissions-Policy en cada respuesta estática.
//  - `assets/` (nombres con hash de Vite): `public, max-age=31536000, immutable`; el resto
//    (index, tema): `no-cache`. La API conserva su `Cache-Control: no-store`.
//
// Rutas: los archivos salen de `<dir>/login` y `<dir>/admin` en un mapa en memoria (la búsqueda es
// exacta: no hay forma de salir del directorio). Las rutas de pantalla de login-ui (tabla cerrada,
// `LOGIN_UI_ROUTES`) devuelven su index; cualquier otra ruta "de navegador" (sin extensión y fuera
// de los prefijos de la API) cae en el index de admin-console, que resuelve su propio "no encontrado".
// Solo GET/HEAD: el resto de métodos sigue al enrutador de Nest.
import { createHash } from "node:crypto";
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { extname, join } from "node:path";
import { gzipSync } from "node:zlib";
import type { NextFunction, Request, RequestHandler, Response } from "express";
import type { UiConfig } from "../core/config";

/** Pantallas de login-ui (espejo de `node/apps/login-ui/src/router.ts`; un test lo mantiene al día). */
export const LOGIN_UI_ROUTES: readonly string[] = [
  "/login",
  "/consent",
  "/terms",
  "/notice",
  "/error",
  "/logout",
  "/reset",
  "/register",
  "/verify-email",
  "/mfa",
  "/mfa/enroll",
  "/stepup",
  "/device",
  "/account",
];

/** Prefijos de la API del servidor: jamás caen en el fallback de las SPA (siguen a Nest y su 404 JSON). */
export const RESERVED_PREFIXES: readonly string[] = [
  "/oauth2",
  "/userinfo",
  "/v1",
  "/captcha/v1",
  "/health",
  "/.well-known",
];

const MAX_TOTAL_BYTES = 64 * 1024 * 1024;
const IMMUTABLE = "public, max-age=31536000, immutable";
const NO_CACHE = "no-cache";

const MIME: Readonly<Record<string, string>> = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".mjs": "text/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".jpg": "image/jpeg",
  ".jpeg": "image/jpeg",
  ".webp": "image/webp",
  ".gif": "image/gif",
  ".ico": "image/x-icon",
  ".woff": "font/woff",
  ".woff2": "font/woff2",
  ".ttf": "font/ttf",
  ".txt": "text/plain; charset=utf-8",
  ".webmanifest": "application/manifest+json",
};
const COMPRESSIBLE = new Set([".html", ".js", ".mjs", ".css", ".json", ".svg", ".txt"]);

interface Entry {
  readonly body: Buffer;
  readonly gzip: Buffer | undefined;
  readonly type: string;
  readonly etag: string;
  readonly cache: string;
}

/** CSP de las UIs (misma política que `security-headers.conf.template` y `csp.ts` de cada UI). */
export function buildUiCsp(ui: UiConfig, frameSrc: "'self'" | "'none'"): string {
  const list = (extra: readonly string[]): string => ["'self'", ...extra].join(" ");
  return [
    "default-src 'none'",
    "script-src 'self'",
    `style-src ${list(ui.styleOrigins)}`,
    `img-src ${["'self'", "data:", ...ui.imgOrigins].join(" ")}`,
    `font-src ${list(ui.fontOrigins)}`,
    "connect-src 'self'",
    `frame-src ${frameSrc}`,
    "form-action 'self'",
    "base-uri 'none'",
    "object-src 'none'",
    "frame-ancestors 'none'",
  ].join("; ");
}

function makeEntry(body: Buffer, ext: string, cache: string): Entry {
  const etag = `"${createHash("sha256").update(body).digest("base64url").slice(0, 22)}"`;
  const gzip =
    COMPRESSIBLE.has(ext) && body.length > 512 ? gzipSync(body, { level: 9 }) : undefined;
  return { body, gzip, type: MIME[ext] ?? "application/octet-stream", etag, cache };
}

function walk(root: string, rel = ""): string[] {
  const out: string[] = [];
  for (const dirent of readdirSync(join(root, rel), { withFileTypes: true })) {
    const next = rel === "" ? dirent.name : `${rel}/${dirent.name}`;
    if (dirent.isDirectory()) out.push(...walk(root, next));
    else if (dirent.isFile()) out.push(next);
  }
  return out;
}

export class StaticUiError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "StaticUiError";
  }
}

interface Loaded {
  readonly files: Map<string, Entry>;
  readonly loginIndex: Entry;
  readonly adminIndex: Entry;
}

function load(ui: UiConfig): Loaded {
  const files = new Map<string, Entry>();
  const indexes: Entry[] = [];
  let total = 0;
  for (const app of ["login", "admin"] as const) {
    const root = join(ui.dir, app);
    if (!existsSync(join(root, "index.html"))) {
      throw new StaticUiError(`SERVE_UI=true pero falta ${app}/index.html en UI_STATIC_DIR`);
    }
    for (const rel of walk(root)) {
      const abs = join(root, rel);
      total += statSync(abs).size;
      if (total > MAX_TOTAL_BYTES) throw new StaticUiError("UI_STATIC_DIR supera los 64 MiB");
      const body = readFileSync(abs);
      if (rel === "index.html") {
        indexes.push(makeEntry(body, ".html", NO_CACHE));
        continue;
      }
      const url = `/${rel}`;
      const entry = makeEntry(
        body,
        extname(rel).toLowerCase(),
        rel.startsWith("assets/") ? IMMUTABLE : NO_CACHE,
      );
      const prev = files.get(url);
      if (prev !== undefined && prev.etag !== entry.etag) {
        throw new StaticUiError(
          `archivo repetido con contenido distinto entre login y admin: ${url}`,
        );
      }
      files.set(url, entry);
    }
  }
  const [loginIndex, adminIndex] = indexes;
  if (loginIndex === undefined || adminIndex === undefined) {
    throw new StaticUiError("faltan los index.html de las UIs");
  }
  // El tema se configura con orígenes de estilos (como el `config.json` que genera nginx al arrancar).
  const themeConfig = Buffer.from(JSON.stringify({ fontOrigins: ui.styleOrigins }));
  files.set("/theme/config.json", makeEntry(themeConfig, ".json", NO_CACHE));
  return { files, loginIndex, adminIndex };
}

const isReserved = (path: string): boolean =>
  RESERVED_PREFIXES.some((p) => path === p || path.startsWith(`${p}/`));

/** Fallback de SPA solo para rutas "de navegador": sin extensión y fuera de la API. */
const isBrowserRoute = (path: string): boolean => {
  const last = path.slice(path.lastIndexOf("/") + 1);
  return !last.includes(".") && !isReserved(path) && !path.startsWith("/assets/");
};

export function createStaticUiMiddleware(ui: UiConfig): RequestHandler {
  const { files, loginIndex, adminIndex } = load(ui);
  const loginCsp = buildUiCsp(ui, "'self'");
  const adminCsp = buildUiCsp(ui, "'none'");
  const loginRoutes = new Set(LOGIN_UI_ROUTES);

  const send = (req: Request, res: Response, entry: Entry, csp: string): void => {
    res.setHeader("Content-Security-Policy", csp);
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader("Referrer-Policy", "no-referrer");
    res.setHeader("Cross-Origin-Opener-Policy", "same-origin");
    // `credentialless`: aísla el contexto sin romper imágenes/fuentes de orígenes permitidos por la CSP.
    res.setHeader("Cross-Origin-Embedder-Policy", "credentialless");
    res.setHeader("Permissions-Policy", "camera=(), microphone=(), geolocation=()");
    res.setHeader("Cache-Control", entry.cache);
    res.setHeader("ETag", entry.etag);
    res.setHeader("Content-Type", entry.type);
    res.setHeader("Vary", "Accept-Encoding");
    if (req.headers["if-none-match"] === entry.etag) {
      res.status(304).end();
      return;
    }
    const gzipped = /\bgzip\b/.test(req.headers["accept-encoding"] ?? "") ? entry.gzip : undefined;
    const body = gzipped ?? entry.body;
    if (gzipped !== undefined) res.setHeader("Content-Encoding", "gzip");
    res.setHeader("Content-Length", String(body.length));
    res.status(200);
    if (req.method === "HEAD") res.end();
    else res.end(body);
  };

  return (req: Request, res: Response, next: NextFunction): void => {
    if (req.method !== "GET" && req.method !== "HEAD") {
      next();
      return;
    }
    const path = req.path.length > 1 ? req.path.replace(/\/+$/, "") : req.path;
    const file = files.get(path);
    if (file !== undefined) {
      send(req, res, file, adminCsp);
      return;
    }
    if (loginRoutes.has(path)) {
      send(req, res, loginIndex, loginCsp);
      return;
    }
    if (isBrowserRoute(path)) {
      send(req, res, adminIndex, adminCsp);
      return;
    }
    next();
  };
}
