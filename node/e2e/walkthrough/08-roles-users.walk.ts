// Roles (crear, editar permisos, MFA por rol, inactivar, borrar y restaurar), usuarios (alta, rol,
// borrar y restaurar) y el enrolado de TOTP EXIGIDO por el rol en el login (pantalla mfa/enroll).
import { type BrowserContext, type Page } from "@playwright/test";
import { expect, test } from "./support/fixtures";
import { totp } from "../tests/helpers";
import { act, loginAdmin } from "./support/admin";
import { confirmDelete, includeDeleted, rowButton } from "./support/admin-ui";
import { WIDTHS, audit } from "./support/responsive";
import { RUN_ID, pace, probe, settle, shot, type Probe } from "./support/helpers";

const ROLE = `walk-rolmfa-${RUN_ID}`;
const EMAIL = `walk.rol.${RUN_ID}@example.com`;
const PASSWORD = "Walkthrough-rol-2026-ddd";
const noop = { allowHttp: [/^4\d\d /] };

let context: BrowserContext;
let page: Page;
let p: Probe;

test.beforeAll(async ({ browser }) => {
  ({ context, page, p } = await loginAdmin(browser));
});
test.afterAll(async () => {
  await context.close();
});

test("rol: crear, editar permisos, política MFA obligatoria con TOTP, inactivar y activar", async () => {
  await page.goto("/roles");
  await act(page, async () => {
    await page.getByLabel("Nombre del rol").fill(ROLE);
    await page.getByLabel("Descripción", { exact: true }).fill("Rol del recorrido con MFA");
    // selector del catálogo (la consola de la demo tiene permissions:read): casilla, no texto libre
    await page
      .getByRole("group", { name: "Permisos iniciales" })
      .getByRole("checkbox", { name: /^audit:read/ })
      .check();
    await page.getByRole("button", { name: "Crear rol" }).click();
    await expect(await rowButton(page, `Permisos de ${ROLE}`)).toBeVisible({
      timeout: 6000,
    });
  });
  await (await rowButton(page, `Permisos de ${ROLE}`)).dispatchEvent("click");
  await act(page, async () => {
    // ya trae audit:read tildado; se suma data-audit:read del catálogo
    await page
      .getByRole("group", { name: "Permisos del catálogo" })
      .getByRole("checkbox", { name: /^data-audit:read/ })
      .check();
    await page.getByRole("button", { name: "Guardar permisos" }).click();
    // el editor se cierra al guardar: la fila queda con 2 permisos
    await expect(
      page
        .getByRole("row", { name: new RegExp(ROLE) })
        .getByRole("cell", { name: "2", exact: true }),
    ).toBeVisible({ timeout: 6000 });
  });
  await shot(page, "roles-permisos-editados");
  await (await rowButton(page, `Permisos de ${ROLE}`)).dispatchEvent("click");
  await act(page, async () => {
    await page.getByLabel("Modo MFA del rol").selectOption("required");
    await page.getByRole("checkbox", { name: "Aplicación TOTP" }).check();
    await page.getByRole("button", { name: "Guardar MFA del rol" }).click();
    await expect(
      page.getByRole("status").filter({ hasText: /Política MFA del rol guardada/ }),
    ).toBeVisible({
      timeout: 6000,
    });
  });
  await shot(page, "roles-mfa-obligatoria");
  await (await rowButton(page, `Inactivar ${ROLE}`, true)).dispatchEvent("click");
  await expect(await rowButton(page, `Activar ${ROLE}`, true)).toBeVisible();
  await (await rowButton(page, `Activar ${ROLE}`, true)).dispatchEvent("click");
  await expect(await rowButton(page, `Inactivar ${ROLE}`, true)).toBeVisible();
  await p.check("roles: editar", noop);
});

test("usuario: alta con contraseña y asignación del rol", async () => {
  await page.goto("/users");
  await act(page, async () => {
    await page.getByLabel("Correo electrónico", { exact: true }).fill(EMAIL);
    await page.getByLabel("Nombre", { exact: true }).fill("Walk Rol");
    await page.getByLabel("Contraseña inicial (opcional)", { exact: true }).fill(PASSWORD);
    await page.getByRole("button", { name: "Crear usuario" }).click();
    await expect(await rowButton(page, `Gestionar ${EMAIL}`)).toBeVisible({
      timeout: 6000,
    });
  });
  await (await rowButton(page, `Gestionar ${EMAIL}`)).dispatchEvent("click");
  await act(page, async () => {
    await page.getByRole("combobox", { name: "Rol", exact: true }).selectOption({ label: ROLE });
    await page.getByRole("button", { name: "Asignar rol" }).click();
    await expect(page.getByRole("status").filter({ hasText: /Rol asignado/ })).toBeVisible({
      timeout: 6000,
    });
  });
  await shot(page, "usuarios-rol-asignado");
  await p.check("usuarios: rol", noop);
});

test("login con el rol que exige MFA: la persona enrola TOTP en el acto y entra", async ({
  browser,
}) => {
  const ctx = await browser.newContext({ locale: "es-AR" });
  const pg = await ctx.newPage();
  const pr = probe(pg);
  await pace("bff-login");
  await pg.goto("/account");
  await pg.waitForURL(/\/login\?interaction_id=/);
  await pace("login");
  await pg.getByLabel("Correo electrónico").fill(EMAIL);
  await pg.getByLabel("Contraseña").fill(PASSWORD);
  await pg.getByRole("button", { name: "Ingresar", exact: true }).click();
  const enroll = pg.getByRole("heading", { name: "Configurá la verificación en dos pasos" });
  const terms = pg.getByLabel(/Acepto/);
  await expect(enroll.or(terms)).toBeVisible();
  if (await terms.isVisible()) {
    await terms.check();
    await pg.getByRole("button", { name: "Aceptar y continuar" }).click();
  }
  await expect(enroll).toBeVisible();
  await shot(pg, "login-enrolar-mfa-exigido");
  for (const w of WIDTHS) {
    await pg.setViewportSize({ width: w.width, height: w.height });
    await audit(pg, "login-enrolar-mfa", w);
  }
  await pg.setViewportSize({ width: 1280, height: 720 });
  await pg.getByRole("button", { name: "App autenticadora" }).click();
  const secret = ((await pg.locator("code").first().textContent()) ?? "").trim();
  expect(secret).toMatch(/^[A-Z2-7]{16,}$/);
  await shot(pg, "login-enrolar-totp");
  await pg.getByRole("textbox", { name: "Código", exact: true }).fill(totp(secret));
  await pace("mfa");
  await pg.getByRole("button", { name: "Confirmar" }).click();
  const later = pg.getByRole("button", { name: "Más tarde" });
  const codes = pg.getByRole("list", { name: "Códigos de recuperación" });
  const me = pg.getByRole("heading", { level: 1, name: "Mi cuenta" });
  // Tras el alta del factor: códigos de recuperación, términos pendientes y/o aviso, en ese orden.
  for (let i = 0; i < 6 && !(await me.isVisible().catch(() => false)); i++) {
    if (await codes.isVisible().catch(() => false)) {
      await shot(pg, "login-enrolar-codigos-recuperacion");
      await pg.getByRole("button", { name: /Ya los guardé/ }).click();
    } else if (
      await pg
        .getByLabel(/Acepto/)
        .isVisible()
        .catch(() => false)
    ) {
      await pg.getByLabel(/Acepto/).check();
      await pg.getByRole("button", { name: "Aceptar y continuar" }).click();
    } else if (await later.isVisible().catch(() => false)) {
      await later.click();
    }
    await pg.waitForTimeout(600);
  }
  await expect(me).toBeVisible();
  await settle(pg);
  await shot(pg, "login-enrolar-listo-mi-cuenta");
  await pr.check("login: enrolar TOTP exigido por rol", { allowHttp: [/^4\d\d /] });
  await ctx.close();
});

test("quitar el rol, borrar y restaurar el usuario; borrar y restaurar el rol", async () => {
  await page.goto("/users");
  await (await rowButton(page, `Gestionar ${EMAIL}`)).dispatchEvent("click");
  await act(page, async () => {
    await page.getByRole("combobox", { name: "Rol", exact: true }).selectOption({ label: ROLE });
    await page.getByRole("button", { name: "Quitar rol" }).click();
    await expect(page.getByRole("status").filter({ hasText: /Rol quitado/ })).toBeVisible({
      timeout: 6000,
    });
  });
  await confirmDelete(page, "Eliminar usuario");
  await expect(page.getByRole("status").filter({ hasText: /Usuario eliminado/ })).toBeVisible();
  await includeDeleted(page, true);
  await shot(page, "usuarios-eliminado-visible");
  await act(page, async () => {
    await (await rowButton(page, `Restaurar ${EMAIL}`, true)).dispatchEvent("click");
    await expect(page.getByRole("status").filter({ hasText: /Usuario restaurado/ })).toBeVisible({
      timeout: 6000,
    });
  });
  await includeDeleted(page, false);
  await (await rowButton(page, `Gestionar ${EMAIL}`)).dispatchEvent("click");
  await confirmDelete(page, "Eliminar usuario");
  await expect(page.getByRole("status").filter({ hasText: /Usuario eliminado/ })).toBeVisible();

  await page.goto("/roles");
  await confirmDelete(page, `Eliminar ${ROLE}`);
  await expect(page.getByRole("row", { name: new RegExp(ROLE) })).toHaveCount(0);
  await includeDeleted(page, true);
  await shot(page, "roles-eliminado-visible");
  await act(page, async () => {
    await (await rowButton(page, `Restaurar ${ROLE}`, true)).dispatchEvent("click");
    // la lista recarga desde la primera página (con eliminados): se pagina hasta la fila restaurada
    await expect(await rowButton(page, `Eliminar ${ROLE}`, true)).toBeVisible({ timeout: 6000 });
  });
  await includeDeleted(page, false);
  // recarga limpia: tras paginar con eliminados la lista puede repetir filas hasta volver a pedirla
  await page.goto("/roles");
  await confirmDelete(page, `Eliminar ${ROLE}`);
  await p.check("roles/usuarios: borrar y restaurar", noop);
});
