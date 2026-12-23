// Verificación de arreglos de front SIN reiniciar la demo: con `WALK_UI_BUILD=1` (o una carpeta
// `apps` con `admin-console/dist` y `login-ui/dist`), los assets de las UIs (JS/CSS) que pide la
// página se sirven desde la build local en lugar de la que cargó el servidor al arrancar (la API
// sigue siendo la de la demo). Se mapea el asset `index-*` que referencia el HTML de la demo (en
// `<demo>/ui/{admin,login}`) al `index-*` de la build local de la misma app; los chunks nuevos se
// sirven por nombre. Sin la variable no hace nada: el recorrido prueba lo que corre.
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { extname, join } from "node:path";
import { fileURLToPath } from "node:url";
import type { BrowserContext } from "@playwright/test";
import { DEMO_DIR } from "./helpers";

const TYPES: Record<string, string> = {
  ".js": "application/javascript",
  ".css": "text/css",
  ".svg": "image/svg+xml",
  ".woff2": "font/woff2",
  ".png": "image/png",
};

function appsDir(): string | undefined {
  const v = process.env.WALK_UI_BUILD;
  if (v === undefined || v === "" || v === "0") return undefined;
  return v === "1" ? fileURLToPath(new URL("../../../apps/", import.meta.url)) : v;
}

/** `index-<hash>.<ext>` de cada app: nombre viejo (demo) -> archivo nuevo (build local). */
function entryMap(apps: string): Map<string, string> {
  const map = new Map<string, string>();
  for (const [demo, dist] of [
    ["admin", "admin-console"],
    ["login", "login-ui"],
  ] as const) {
    const oldDir = join(DEMO_DIR, "ui", demo, "assets");
    const newDir = join(apps, dist, "dist", "assets");
    if (!existsSync(oldDir) || !existsSync(newDir)) continue;
    for (const ext of [".js", ".css"]) {
      const fresh = readdirSync(newDir).find((f) => f.startsWith("index-") && f.endsWith(ext));
      if (fresh === undefined) continue;
      for (const old of readdirSync(oldDir).filter(
        (f) => f.startsWith("index-") && f.endsWith(ext),
      )) {
        map.set(old, join(newDir, fresh));
      }
    }
  }
  return map;
}

export async function applyLocalBuild(context: BrowserContext): Promise<void> {
  const apps = appsDir();
  if (apps === undefined) return;
  const map = entryMap(apps);
  const dirs = [join(apps, "admin-console", "dist"), join(apps, "login-ui", "dist")];
  await context.route(/^https?:\/\/localhost:3000\/assets\/.*/, async (route) => {
    const name = new URL(route.request().url()).pathname.replace(/^\/assets\//, "");
    const file =
      map.get(name) ?? dirs.map((d) => join(d, "assets", name)).find((f) => existsSync(f));
    if (file === undefined) return route.fallback();
    return route.fulfill({
      body: readFileSync(file),
      contentType: TYPES[extname(file)] ?? "application/octet-stream",
    });
  });
}
