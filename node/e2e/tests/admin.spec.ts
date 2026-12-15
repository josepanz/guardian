// admin-console sobre la sesión BFF REAL: login por el BFF (PKCE y state en cookie, el login hospedado
// es el de login-ui), cero tokens en JS, y los flujos principales — crear un client y ver su secreto
// UNA sola vez, comprobar que la credencial emitida funciona, rotarla (la nueva se muestra una vez),
// ver master keys sin material de clave y verificar la cadena de auditoría. Usa el admin del seed.
import { readFileSync } from "node:fs";
import { expect, test, type Page } from "@playwright/test";
import { ADMIN_EMAIL, ADMIN_PASSWORD, fillLogin } from "./helpers";

test.describe.configure({ mode: "serial" });

const CONSOLE = "http://localhost:5175";
const SERVER = "http://localhost:3000";

test.use({ baseURL: CONSOLE });

// Los tutoriales arrancan solos la primera vez y su overlay tapa la pantalla: el e2e los da por vistos
// (mismo formato que `tour-storage.ts`; los ids salen de `tours.ts` para no desincronizarse).
const TOUR_IDS = [
  ...readFileSync(
    new URL("../../apps/admin-console/src/tour/tours.ts", import.meta.url),
    "utf8",
  ).matchAll(/^ {2}"?([a-zA-Z-]+)"?: \[/gm),
].flatMap((m) => (m[1] === undefined ? [] : [m[1]]));

async function openConsole(page: Page, path = "/"): Promise<void> {
  await page.addInitScript((ids: string[]) => {
    window.localStorage.setItem(
      "gd-admin-tours:v1",
      JSON.stringify(Object.fromEntries(ids.map((id) => [id, true]))),
    );
  }, TOUR_IDS);
  await page.goto(path);
  await fillLogin(page, ADMIN_EMAIL, ADMIN_PASSWORD);
  await expect(page.getByRole("link", { name: "Clients" })).toBeVisible();
}

test("inicia sesión por el BFF y no deja tokens en el navegador accesibles a JS", async ({
  page,
  context,
}) => {
  await openConsole(page);
  await expect(page.getByRole("heading", { level: 1, name: "Inicio" })).toBeVisible();
  await expect(page.getByText(ADMIN_EMAIL).first()).toBeVisible();
  await expect(page.getByLabel("Permisos concedidos", { exact: true })).toContainText(
    "api-clients:*",
  );
  const view = await page.evaluate(() => ({
    // Solo preferencias de la consola (idioma y tutoriales vistos), nunca tokens ni datos de sesión.
    local: Object.keys(window.localStorage).filter(
      (k) => k !== "gd-admin-lang" && k !== "gd-admin-tours:v1",
    ),
    localValues: Object.values(window.localStorage).join("\n"),
    session: window.sessionStorage.length,
    cookie: document.cookie,
    html: document.documentElement.outerHTML,
  }));
  expect(view.local).toEqual([]);
  expect(view.localValues).not.toMatch(/eyJ|gdn_|gcs|gak/);
  expect(view.session).toBe(0);
  expect(view.cookie).not.toMatch(/gdn_(at|rt)/);
  expect(view.html).not.toMatch(/eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/); // ningún JWT en el DOM
  const cookies = await context.cookies();
  expect(cookies.find((c) => c.name === "__Host-gdn_at")?.httpOnly).toBe(true);
  expect(cookies.find((c) => c.name === "__Secure-gdn_rt")?.httpOnly).toBe(true);
});

test("crear un client: el secreto y la API key se ven una sola vez y funcionan; rotar entrega una nueva", async ({
  page,
  request,
}) => {
  await openConsole(page, "/clients");
  const name = `e2e-client-${String(Date.now())}`;
  await page.getByLabel("Nombre del client", { exact: true }).fill(name);
  await page.getByLabel("Consumer", { exact: true }).selectOption({ label: "demo-consumer" });
  await page.getByLabel("basic", { exact: true }).check();
  await page.getByRole("textbox", { name: /Scopes/ }).fill("reports:read");
  await page.getByRole("button", { name: "Crear client" }).click();

  const shown = page.getByRole("region", { name: `Credenciales de ${name}` });
  await expect(shown).toBeVisible();
  const [secret, apiKey] = await shown.getByTestId("secret-value").allTextContents();
  expect(secret).toMatch(/^gcs1_[A-Za-z0-9_-]{40,}$/);
  expect(apiKey).toMatch(/^gdn_[a-z0-9]+_[A-Za-z0-9]+_[A-Za-z0-9]+_[A-Za-z0-9]+$/);

  // La credencial emitida es real: el auth-server la acepta.
  const ok = await request.get(`${SERVER}/v1/client/whoami`, {
    headers: { "x-api-key": apiKey ?? "" },
  });
  expect(ok.status()).toBe(200);

  // Una sola vez: al descartarlo desaparece del DOM y no vuelve (ni recargando).
  await shown.getByRole("button", { name: "Ya lo guardé" }).click();
  await expect(shown).toHaveCount(0);
  await expect(page.locator("body")).not.toContainText(secret ?? "x");
  await page.reload();
  await expect(page.locator("body")).not.toContainText(secret ?? "x");
  await expect(page.locator("body")).not.toContainText(apiKey ?? "x");

  // Rotar la API key: la nueva se muestra una vez, es distinta y funciona.
  await page.getByRole("button", { name: `Credenciales de ${name}` }).click();
  await page
    .getByRole("button", { name: /^Rotar (?!secreto)/ })
    .first()
    .click();
  const rotated = page.getByRole("region", { name: `Credencial nueva de ${name}` });
  await expect(rotated).toBeVisible();
  const fresh = (await rotated.getByTestId("secret-value").first().textContent()) ?? "";
  expect(fresh).not.toBe(apiKey);
  const works = await request.get(`${SERVER}/v1/client/whoami`, {
    headers: { "x-api-key": fresh },
  });
  expect(works.status()).toBe(200);
  await rotated.getByRole("button", { name: "Ya lo guardé" }).click();
  await expect(page.locator("body")).not.toContainText(fresh);
  // Con gracia 0 la key anterior deja de valer (la caché positiva se invalida con el feed de revocaciones).
  await expect
    .poll(
      async () =>
        (
          await request.get(`${SERVER}/v1/client/whoami`, {
            headers: { "x-api-key": apiKey ?? "" },
          })
        ).status(),
      { timeout: 15_000 },
    )
    .toBe(401);
});

test("master keys (solo versión, estado y KCV) y verificación de la cadena de auditoría", async ({
  page,
}) => {
  await openConsole(page, "/master-keys");
  const table = page.getByRole("table", { name: "Master keys" });
  await expect(table.getByText("active")).toBeVisible();
  await expect(table.locator("code").first()).toHaveText(/^[0-9a-f]{6}$/);
  await expect(page.locator("body")).not.toContainText("a1b2c3d4e5f60718");

  await page.getByRole("link", { name: "Auditoría", exact: true }).click();
  await expect(page.getByRole("table", { name: "Eventos de auditoría" })).toBeVisible();
  await page.getByRole("button", { name: "Verificar cadena" }).click();
  await expect(page.getByRole("status")).toContainText("Cadena íntegra");
});
