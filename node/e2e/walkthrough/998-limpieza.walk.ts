// Limpieza de la demo: borra lo que dejaron corridas viejas o interrumpidas con prefijo walk-/walk.
// (personas, roles, clientes OAuth, webhooks, APIs, emisores, fuentes, clients, consumers, rulesets,
// sitios de captcha y campos de atributos). Nunca toca datos sin ese prefijo.
import { type BrowserContext, type Page } from "@playwright/test";
import { test } from "./support/fixtures";
import { loginAdmin } from "./support/admin";
import { sweepRows } from "./support/admin-ui";
import { type Probe } from "./support/helpers";

const noop = { allowHttp: [/^4\d\d /] };
const SCREENS: readonly { path: string; delete: RegExp }[] = [
  { path: "/roles", delete: /^Eliminar walk-/ },
  { path: "/oauth-clients", delete: /^Eliminar cliente walk-/ },
  { path: "/webhooks", delete: /^Eliminar webhook walk-/ },
  { path: "/resources", delete: /^Borrar el recurso .*walk/ },
  { path: "/trusted-issuers", delete: /^Eliminar emisor .*walk/ },
  { path: "/sources", delete: /^Eliminar source .*walk/ },
  { path: "/clients", delete: /^Eliminar client walk-/ },
  { path: "/consumers", delete: /^Eliminar consumer walk-/ },
  { path: "/email-rules", delete: /^Eliminar ruleset walk-/ },
  { path: "/captcha", delete: /^Eliminar sitio walk-/ },
  { path: "/attributes", delete: /^Eliminar el campo walk_/ },
];

let context: BrowserContext;
let page: Page;
let p: Probe;

test.beforeAll(async ({ browser }) => {
  ({ context, page, p } = await loginAdmin(browser));
});
test.afterAll(async () => {
  await context.close();
});

test("limpieza: restos de corridas anteriores (solo prefijo walk)", async () => {
  test.setTimeout(6_000_000);
  for (const s of SCREENS) {
    const n = await sweepRows(page, s.path, s.delete);
    if (n > 0) console.log(`limpieza ${s.path}: ${String(n)} borrados`);
  }
  const users = await sweepRows(page, "/users", /^Eliminar usuario$/, /^Gestionar walk\./);
  if (users > 0) console.log(`limpieza /users: ${String(users)} borrados`);
  await p.check("limpieza", noop);
});
