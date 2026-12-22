// Responsive: las pantallas principales de login-ui, Mi cuenta y admin-console en móvil (390x844),
// tablet (768x1024) y escritorio (1440x900), con captura y verificación de que el documento NO
// tiene scroll horizontal. En móvil también se informa de los controles táctiles menores a 44 px.
import { expect, test } from "./support/fixtures";
import { loginAdmin } from "./support/admin";
import { applyLocalBuild } from "./support/local-build";
import { pace, settle } from "./support/helpers";
import { WIDTHS, audit } from "./support/responsive";
import { ROUTES } from "./support/routes";

test.describe.configure({ mode: "serial" });

for (const w of WIDTHS) {
  test(`login-ui ${w.name}`, async ({ browser }) => {
    const ctx = await browser.newContext({
      locale: "es-AR",
      viewport: { width: w.width, height: w.height },
    });
    await applyLocalBuild(ctx);
    const page = await ctx.newPage();
    await pace("bff-login");
    await page.goto("/");
    await page.waitForURL(/\/login\?interaction_id=/);
    await audit(page, "login", w);
    // Navegación directa (con la interacción actual): con una build local de login-ui contra un
    // servidor sin `registrationEnabled` el enlace "Crear una cuenta" no se ofrece.
    const id = new URL(page.url()).searchParams.get("interaction_id") ?? "";
    await page.goto(`/register?interaction_id=${id}&tenant=demo&lang=es`);
    await expect(page.getByRole("heading", { name: "Crear una cuenta" })).toBeVisible();
    await audit(page, "registro", w);
    await page.goto(`/reset?interaction_id=${id}&tenant=demo&lang=es`);
    await expect(page.getByRole("heading", { name: "Recuperar contraseña" })).toBeVisible();
    await audit(page, "recuperar", w);
    await page.goto("/device");
    await audit(page, "device", w);
    await ctx.close();
  });
}

test("Mi cuenta y admin-console en los 3 anchos", async ({ browser }) => {
  const { context, page } = await loginAdmin(browser);
  for (const w of WIDTHS) {
    await page.setViewportSize({ width: w.width, height: w.height });
    await page.goto("/account");
    await expect(page.getByRole("heading", { level: 1, name: "Mi cuenta" })).toBeVisible();
    await audit(page, "mi-cuenta", w);
    for (const r of ROUTES) {
      await page.goto(r.path);
      await expect(
        page.getByRole("heading", { level: 1, name: r.heading, exact: true }),
      ).toBeVisible();
      await audit(page, `admin-${r.name}`, w);
    }
  }
  await context.close();
});

test("pantallas de detalle y de edición de la consola en los 3 anchos", async ({ browser }) => {
  const { context, page } = await loginAdmin(browser);
  const detail: [string, string, () => Promise<void>][] = [
    [
      "tenant-editar",
      "/tenants",
      async () => {
        await page.getByRole("button", { name: "Editar demo", exact: true }).click();
      },
    ],
    [
      "usuario-gestionar",
      "/users",
      async () => {
        await page.getByRole("button", { name: "Gestionar ana.gomez@example.com" }).click();
      },
    ],
    [
      "rol-permisos",
      "/roles",
      async () => {
        await page.getByRole("button", { name: "Permisos de pedidos-supervisor" }).click();
      },
    ],
    [
      "cliente-oauth-credenciales",
      "/oauth-clients",
      async () => {
        await page.getByRole("button", { name: "Credenciales de Demo SPA" }).click();
      },
    ],
    [
      "recurso-detalle",
      "/resources",
      async () => {
        await page
          .getByRole("button", { name: /^Administrar https:\/\/api\.example\.com/ })
          .click();
      },
    ],
    [
      "legal-aceptaciones",
      "/legal",
      async () => {
        await page
          .getByRole("button", { name: /^Ver quién aceptó la versión/ })
          .first()
          .click();
      },
    ],
    [
      "identidades-editar",
      "/sources",
      async () => {
        await page.getByRole("button", { name: "Editar internal" }).click();
      },
    ],
  ];
  for (const w of WIDTHS) {
    await page.setViewportSize({ width: w.width, height: w.height });
    for (const [name, path, open] of detail) {
      await page.goto(path);
      await settle(page, 400);
      await open();
      await audit(page, `detalle-${name}`, w);
    }
  }
  await context.close();
});
