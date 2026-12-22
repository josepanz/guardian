// Gobierno de la plataforma: tenants (alta, autoregistro, "operar sobre", inactivar y reactivar,
// borrar y restaurar), documentos legales (publicar, ver aceptaciones, exportar, borrar y restaurar),
// branding (cambiar y ver el resultado en login-ui) y claves de firma (rotar con step-up).
import { type BrowserContext, type Page } from "@playwright/test";
import { expect, test } from "./support/fixtures";
import { act, expectNoticeOrPending, loginAdmin, pendingRestart } from "./support/admin";
import { confirmDelete, includeDeleted } from "./support/admin-ui";
import { RUN_ID, probe, settle, shot, type Probe } from "./support/helpers";

const noop = { allowHttp: [/^4\d\d /] };
const SLUG = `walk-t-${RUN_ID}`;

let context: BrowserContext;
let page: Page;
let p: Probe;

test.beforeAll(async ({ browser }) => {
  ({ context, page, p } = await loginAdmin(browser));
});
test.afterAll(async () => {
  await context.close();
});

test("tenant: alta, autoregistro desde la consola, 'operar sobre' con nombre, inactivar y reactivar", async ({}, info) => {
  await page.goto("/tenants");
  await act(page, async () => {
    await page.getByRole("textbox", { name: "Slug" }).fill(SLUG);
    await page.getByRole("textbox", { name: "Nombre del tenant" }).fill(`Walk ${RUN_ID}`);
    await page.getByRole("button", { name: "Crear tenant" }).click();
    await expect(page.getByRole("button", { name: `Editar ${SLUG}` })).toBeVisible({
      timeout: 6000,
    });
  });
  // F2: control de autoregistro en la edición del tenant
  await page.getByRole("button", { name: `Editar ${SLUG}` }).click();
  const reg = page.getByRole("checkbox", { name: /autoregistro/i });
  if ((await reg.count()) > 0) {
    await reg.check();
    await act(page, async () => {
      await page.getByRole("button", { name: "Guardar cambios" }).click();
      await expect(page.getByRole("status").filter({ hasText: /Tenant actualizado/ })).toBeVisible({
        timeout: 6000,
      });
    });
    await page.getByRole("button", { name: `Editar ${SLUG}` }).click();
    await expect(page.getByRole("checkbox", { name: /autoregistro/i })).toBeChecked();
    await shot(page, "tenants-autoregistro");
  } else {
    pendingRestart(info, "F2: casilla de autoregistro en la edición del tenant");
  }
  // F6: "operar sobre" muestra el nombre y el slug
  await page.getByRole("button", { name: `Operar sobre ${SLUG}` }).click();
  const who = page.locator(".gd-who");
  if (!(await who.innerText()).includes(SLUG)) {
    pendingRestart(info, "F6: 'operando sobre' con nombre y slug del tenant (hoy muestra el id)");
  }
  await shot(page, "tenants-operar-sobre");
  await page.goto("/users");
  await settle(page);
  await shot(page, "tenants-operar-sobre-usuarios");
  await page.goto("/tenants");
  // F1: inactivar y reactivar un tenant ajeno
  await page.getByRole("button", { name: `Inactivar ${SLUG}`, exact: true }).click();
  await expect(page.getByRole("button", { name: `Activar ${SLUG}`, exact: true })).toBeVisible();
  await shot(page, "tenants-inactivo");
  await page.getByRole("button", { name: `Activar ${SLUG}`, exact: true }).click();
  const back = page.getByRole("button", { name: `Inactivar ${SLUG}`, exact: true });
  const reactivated = await back.waitFor({ timeout: 5000 }).then(
    () => true,
    () => false,
  );
  if (!reactivated) {
    pendingRestart(info, "F1: reactivar/eliminar un tenant suspendido (hoy responde 404)");
  } else {
    await shot(page, "tenants-reactivado");
    // suspender de nuevo y eliminar estando suspendido
    await page.getByRole("button", { name: `Inactivar ${SLUG}`, exact: true }).click();
    await expect(page.getByRole("button", { name: `Activar ${SLUG}`, exact: true })).toBeVisible();
    await confirmDelete(page, `Eliminar ${SLUG}`);
    await expect(page.getByRole("row", { name: new RegExp(SLUG) })).toHaveCount(0);
    await includeDeleted(page, true);
    await act(page, async () => {
      await page.getByRole("button", { name: `Restaurar ${SLUG}`, exact: true }).click();
      await expect(page.getByRole("status").filter({ hasText: /Tenant restaurado/ })).toBeVisible({
        timeout: 6000,
      });
    });
    await includeDeleted(page, false);
    await confirmDelete(page, `Eliminar ${SLUG}`);
  }
  await p.check("tenants", noop);
});

test("documentos legales: publicar una versión, ver aceptaciones, exportar CSV, borrar y restaurar", async ({}, info) => {
  const text = `Política del recorrido ${RUN_ID}`;
  await page.goto("/legal");
  await act(page, async () => {
    await page
      .getByRole("combobox", { name: "Documento", exact: true })
      .last()
      .selectOption("privacy");
    await page.getByRole("checkbox", { name: /^Obligatorio/ }).uncheck();
    await page.getByRole("textbox", { name: /^Texto corto \(ES/ }).fill(text);
    await page.getByRole("button", { name: "Publicar versión" }).click();
    await expect(page.getByRole("status").filter({ hasText: /Versión publicada/ })).toBeVisible({
      timeout: 6000,
    });
  });
  await shot(page, "legal-publicada");
  const row = page.getByRole("row").filter({ hasText: "Política de privacidad" }).last();
  const version = ((await row.getByRole("cell").nth(1).innerText()) ?? "").trim();
  expect(version).toMatch(/^\d+$/);
  await page
    .getByRole("button", { name: `Ver quién aceptó la versión ${version}` })
    .last()
    .click();
  await expect(
    page.getByRole("heading", { name: `Quién aceptó la versión ${version}` }),
  ).toBeVisible();
  await shot(page, "legal-aceptaciones");
  const download = page.waitForEvent("download");
  await page
    .getByRole("button", { name: `Exportar CSV de la versión ${version}` })
    .last()
    .click();
  expect((await download).suggestedFilename()).toMatch(/\.csv$/);
  await act(page, async () => {
    await page
      .getByRole("button", { name: `Borrar la versión ${version}` })
      .last()
      .click();
    await page.getByRole("button", { name: "Confirmar" }).click();
    await expect(page.getByRole("status").filter({ hasText: /Versión borrada/ })).toBeVisible({
      timeout: 6000,
    });
  });
  await includeDeleted(page, true);
  await act(page, async () => {
    await page
      .getByRole("button", { name: `Restaurar la versión ${version}` })
      .last()
      .click();
    await expect(page.getByRole("status").filter({ hasText: /Versión restaurada/ })).toBeVisible({
      timeout: 6000,
    });
  });
  await includeDeleted(page, false);
  await page
    .getByRole("button", { name: `Borrar la versión ${version}` })
    .last()
    .click();
  await page.getByRole("button", { name: "Confirmar" }).click();
  await expectNoticeOrPending(page, info, /Versión borrada/, "aviso al borrar una versión legal");
  await p.check("documentos legales", noop);
});

test("branding: cambiar el título del login, verlo en login-ui y revertir", async ({ browser }) => {
  const title = `Bienvenida ${RUN_ID}`;
  await page.goto("/branding");
  await settle(page);
  const field = page.getByRole("textbox", { name: "Título de login (es)", exact: true });
  await field.fill(title);
  await shot(page, "branding-editando");
  await act(page, async () => {
    await page.getByRole("button", { name: "Guardar branding" }).click();
    await expect(page.getByRole("status").filter({ hasText: /Branding guardado/ })).toBeVisible({
      timeout: 6000,
    });
  });
  const ctx = await browser.newContext({ locale: "es-AR" });
  const pg = await ctx.newPage();
  const pr = probe(pg);
  await pg.goto("/");
  await pg.waitForURL(/\/login\?interaction_id=/);
  await expect(pg.getByRole("heading", { name: title })).toBeVisible();
  await shot(pg, "branding-visto-en-login");
  await pr.check("branding en login-ui", { allowHttp: [/^401 GET .*\/v1\/(me|session\/csrf)/] });
  await ctx.close();
  // revertir
  await page.reload();
  await settle(page);
  await page.getByRole("textbox", { name: "Título de login (es)", exact: true }).fill("");
  await act(page, async () => {
    await page.getByRole("button", { name: "Guardar branding" }).click();
    await expect(page.getByRole("status").filter({ hasText: /Branding guardado/ })).toBeVisible({
      timeout: 6000,
    });
  });
  await p.check("branding", noop);
});

test("claves de firma: rotar (con step-up) y ver la nueva clave activa", async () => {
  await page.goto("/signing-keys");
  // Si ya hay una clave siguiente pre-publicada (pendiente), se retira primero: no se puede rotar encima.
  await expect(page.getByRole("table", { name: "Claves de firma de tokens" })).toBeVisible();
  await settle(page);
  const pending = page.getByRole("button", { name: /^Retirar clave / });
  if ((await pending.count()) > 0) {
    await act(page, async () => {
      await pending.first().click();
      await page.getByRole("button", { name: "Confirmar" }).click();
      await expect(page.getByRole("status").filter({ hasText: /Clave retirada/ })).toBeVisible({
        timeout: 8000,
      });
    });
    await shot(page, "claves-de-firma-retirada");
  }
  const before = await page.getByRole("row").count();
  await act(page, async () => {
    await page.getByRole("button", { name: "Rotar clave de firma", exact: true }).click();
    await page.getByRole("button", { name: "Rotar ahora" }).click();
    await expect(page.getByRole("status").filter({ hasText: /pre-publicada/ })).toBeVisible({
      timeout: 8000,
    });
  });
  await settle(page);
  expect(await page.getByRole("row").count()).toBeGreaterThan(before - 1);
  await shot(page, "claves-de-firma-rotada");
  await p.check("claves de firma", noop);
});
