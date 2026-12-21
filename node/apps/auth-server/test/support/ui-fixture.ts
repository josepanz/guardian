// Directorio de UIs falso (`login/` y `admin/` con su index y assets con hash) para probar el modo un
// solo servicio sin compilar las UIs. Devuelve la ruta y una función de limpieza.
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

export const LOGIN_HTML =
  '<!doctype html><html><head><title>login</title><link rel="stylesheet" href="/assets/login-ab12.css"></head><body><div id="root"></div><script type="module" src="/assets/login-ab12.js"></script></body></html>';
export const ADMIN_HTML =
  '<!doctype html><html><head><title>admin</title><link rel="stylesheet" href="/assets/admin-cd34.css"></head><body><div id="root"></div><script type="module" src="/assets/admin-cd34.js"></script></body></html>';
export const BIG_JS = `console.log("${"x".repeat(2000)}");`;

export function makeUiDir(): { readonly dir: string; readonly cleanup: () => void } {
  const dir = mkdtempSync(join(tmpdir(), "guardian-ui-"));
  for (const [app, html, tag] of [
    ["login", LOGIN_HTML, "login-ab12"],
    ["admin", ADMIN_HTML, "admin-cd34"],
  ] as const) {
    mkdirSync(join(dir, app, "assets"), { recursive: true });
    mkdirSync(join(dir, app, "theme"), { recursive: true });
    writeFileSync(join(dir, app, "index.html"), html);
    writeFileSync(join(dir, app, "assets", `${tag}.js`), BIG_JS);
    writeFileSync(join(dir, app, "assets", `${tag}.css`), "body{margin:0}");
    writeFileSync(join(dir, app, "theme", "custom.css"), "");
  }
  return {
    dir,
    cleanup: () => {
      rmSync(dir, { recursive: true, force: true });
    },
  };
}
