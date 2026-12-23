// Mi cuenta completa con una persona nueva (la crea qa.admin): perfil y nombre, idioma, TOTP, passkey
// (autenticador virtual del navegador), código por correo (el código se lee del log de la demo si el
// proveedor console lo escribe), códigos de recuperación (regenerar), quitar un método, sesiones
// (cerrar una y cerrar las demás), cambio de contraseña y cierre de sesión.
import { readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { type BrowserContext, type Page } from "@playwright/test";
import { expect, test } from "./support/fixtures";
import { totp } from "../tests/helpers";
import { act, loginAdmin, pendingRestart } from "./support/admin";
import { confirmDelete, rowButton } from "./support/admin-ui";
import { DEMO_DIR, RUN_ID, pace, probe, settle, shot, type Probe } from "./support/helpers";

const EMAIL = `walk.cta.${RUN_ID}@example.com`;
const PASSWORD = "Walkthrough-cuenta-2026-eee";
const NEXT = "Walkthrough-cuenta-2026-fff";
const LOG = join(DEMO_DIR, "server.log");
const noop = { allowHttp: [/^4\d\d /] };

let secret = "";
let lastStep = 0;
async function freshCode(): Promise<string> {
  while (Math.floor(Date.now() / 30_000) <= lastStep) await new Promise((r) => setTimeout(r, 1000));
  lastStep = Math.floor(Date.now() / 30_000);
  return totp(secret);
}

async function login(page: Page): Promise<void> {
  await pace("bff-login");
  await page.goto("/account");
  await page.waitForURL(/\/login\?interaction_id=/);
  await pace("login");
  await page.getByLabel("Correo electrónico").fill(EMAIL);
  await page.getByLabel("Contraseña").fill(PASSWORD);
  await page.getByRole("button", { name: "Ingresar", exact: true }).click();
  const me = page.getByRole("heading", { level: 1, name: "Mi cuenta" });
  for (let i = 0; i < 6 && !(await me.isVisible().catch(() => false)); i++) {
    const terms = page.getByLabel(/Acepto/);
    const later = page.getByRole("button", { name: "Más tarde" });
    const mfa = page.getByRole("textbox", { name: "Código", exact: true });
    const method = page.getByRole("button", { name: "App autenticadora" });
    if (secret !== "" && (await method.isVisible().catch(() => false))) {
      await method.click();
    } else if (await terms.isVisible().catch(() => false)) {
      await terms.check();
      await page.getByRole("button", { name: "Aceptar y continuar" }).click();
    } else if (await later.isVisible().catch(() => false)) {
      await later.click();
    } else if (secret !== "" && (await mfa.isVisible().catch(() => false))) {
      await mfa.fill(await freshCode());
      await pace("mfa");
      await page.getByRole("button", { name: "Verificar" }).click();
    }
    await page.waitForTimeout(600);
  }
  await expect(me).toBeVisible();
}

/** Si la operación pidió confirmar la identidad (step-up), la cumple con el TOTP y vuelve a Mi cuenta. */
async function stepUpIfAsked(page: Page): Promise<boolean> {
  const again = page.getByRole("button", { name: "Verificar de nuevo" });
  if (!(await again.isVisible().catch(() => false))) return false;
  await again.click();
  await expect(page).toHaveURL(/\/stepup\?interaction_id=/);
  const totpMethod = page.getByRole("button", { name: "App autenticadora" });
  if (await totpMethod.isVisible().catch(() => false)) await totpMethod.click();
  await page.getByRole("textbox", { name: "Código", exact: true }).fill(await freshCode());
  await pace("mfa");
  await page.getByRole("button", { name: "Verificar" }).click();
  await expect(page.getByRole("heading", { level: 1, name: "Mi cuenta" })).toBeVisible();
  return true;
}

async function retryOnStepUp(page: Page, action: () => Promise<void>): Promise<void> {
  await action();
  if (await stepUpIfAsked(page)) await action();
}

async function dismissCodes(page: Page): Promise<void> {
  const codes = page.getByRole("list", { name: "Códigos de recuperación" });
  await expect(codes).toBeVisible();
  await shot(page, "cuenta-codigos-recuperacion");
  await page.getByRole("button", { name: "Ya los guardé, continuar" }).click();
}

let adminCtx: BrowserContext;
let admin: Page;
let pAdmin: Probe;

test.beforeAll(async ({ browser }) => {
  ({ context: adminCtx, page: admin, p: pAdmin } = await loginAdmin(browser));
  await admin.goto("/users");
  await act(admin, async () => {
    await admin.getByLabel("Correo electrónico", { exact: true }).fill(EMAIL);
    await admin.getByLabel("Nombre", { exact: true }).fill("Walk Cuenta");
    await admin.getByLabel("Contraseña inicial (opcional)", { exact: true }).fill(PASSWORD);
    await admin.getByRole("button", { name: "Crear usuario" }).click();
    await expect(await rowButton(admin, `Gestionar ${EMAIL}`)).toBeVisible({
      timeout: 6000,
    });
  });
});

test.afterAll(async () => {
  await admin.goto("/users");
  await (await rowButton(admin, `Gestionar ${EMAIL}`)).dispatchEvent("click");
  await confirmDelete(admin, "Eliminar usuario");
  await pAdmin.check("mi cuenta: limpieza", noop);
  await adminCtx.close();
});

test("Mi cuenta: perfil, nombre, idioma y términos", async ({ page }) => {
  const p = probe(page);
  await login(page);
  await expect(page.getByRole("heading", { name: "Perfil" })).toBeVisible();
  await expect(page.getByText(EMAIL)).toBeVisible();
  await shot(page, "cuenta-perfil");
  await page.getByLabel("Nombre para mostrar").fill("Walk Cuenta Renombrada");
  await page.getByRole("button", { name: "Guardar nombre" }).click();
  await expect(page.getByRole("status").filter({ hasText: "Nombre actualizado" })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Términos aceptados" })).toBeVisible();
  for (const [lang, heading] of [
    ["en", "My account"],
    ["pt", "Minha conta"],
    ["es", "Mi cuenta"],
  ] as const) {
    await page.getByLabel(/^(Idioma|Language)$/).selectOption(lang);
    await expect(page.getByRole("heading", { level: 1, name: heading })).toBeVisible();
    await shot(page, `cuenta-idioma-${lang}`);
  }
  await p.check("mi cuenta: perfil", { allowHttp: [/^401 GET .*\/v1\/(me|session\/csrf)/] });
});

test("Mi cuenta: TOTP, passkey, código por correo, recuperación y quitar un método", async ({
  page,
  context,
}, info) => {
  const p = probe(page);
  await login(page);
  // TOTP
  await page.getByRole("button", { name: "App autenticadora" }).click();
  secret = ((await page.locator("code").first().textContent()) ?? "").trim();
  expect(secret).toMatch(/^[A-Z2-7]{16,}$/);
  await page.getByRole("textbox", { name: "Código", exact: true }).fill(await freshCode());
  await page.getByRole("button", { name: "Confirmar" }).click();
  await dismissCodes(page);
  // passkey con un autenticador virtual
  const cdp = await context.newCDPSession(page);
  await cdp.send("WebAuthn.enable");
  await cdp.send("WebAuthn.addVirtualAuthenticator", {
    options: {
      protocol: "ctap2",
      transport: "internal",
      hasResidentKey: true,
      hasUserVerification: true,
      isUserVerified: true,
      automaticPresenceSimulation: true,
    },
  });
  await retryOnStepUp(page, async () => {
    await page.getByRole("button", { name: "Llave de seguridad o passkey" }).click();
    await page.getByLabel("Nombre (opcional)").fill("Passkey del recorrido");
    await page.getByRole("button", { name: "Registrar llave o passkey" }).click();
    await expect(
      page
        .getByRole("listitem")
        .filter({ hasText: "Passkey del recorrido" })
        .or(page.getByRole("region", { name: "Confirmá tu identidad" })),
    ).toBeVisible({ timeout: 10_000 });
  });
  await shot(page, "cuenta-passkey-agregada");
  const factors = page.getByRole("list", { name: "Métodos de verificación activos" });
  await expect(factors).toContainText("Passkey del recorrido");
  // código por correo (el código se lee del log si el proveedor console lo escribe)
  const mark = statSync(LOG).size;
  await retryOnStepUp(page, async () => {
    const choose = page.getByRole("button", { name: "Código por correo" });
    if (await choose.isVisible().catch(() => false)) await choose.click();
    await page.getByRole("button", { name: "Enviar código" }).click();
    await expect(
      page
        .getByText(/Te enviamos un código a/)
        .or(page.getByRole("region", { name: "Confirmá tu identidad" })),
    ).toBeVisible({ timeout: 10_000 });
  });
  if (
    await page
      .getByText(/Te enviamos un código a/)
      .isVisible()
      .catch(() => false)
  ) {
    await settle(page, 800);
    const fresh = readFileSync(LOG).subarray(mark).toString("utf8");
    const code = /template=\w+ channel=email to=\S+[\s\S]*?\b(\d{6})\b/.exec(fresh)?.[1];
    if (code === undefined) {
      pendingRestart(info, "F3: el proveedor console escribe el código OTP en el log");
      await page.getByRole("button", { name: "Elegir otro método" }).click();
    } else {
      await page.getByRole("textbox", { name: "Código", exact: true }).fill(code);
      await page.getByRole("button", { name: "Confirmar" }).click();
      await expect(factors).toContainText("Código por correo");
      await shot(page, "cuenta-correo-agregado");
    }
  }
  // regenerar los códigos de recuperación
  await retryOnStepUp(page, async () => {
    await page.getByRole("button", { name: "Generar códigos nuevos" }).click();
    await expect(
      page
        .getByRole("list", { name: "Códigos de recuperación" })
        .or(page.getByRole("region", { name: "Confirmá tu identidad" })),
    ).toBeVisible({ timeout: 10_000 });
  });
  await dismissCodes(page);
  await expect(page.getByText(/Códigos sin usar: 10/)).toBeVisible();
  // quitar la passkey
  const passkeyRow = factors.getByRole("listitem").filter({ hasText: "Passkey del recorrido" });
  await retryOnStepUp(page, async () => {
    await passkeyRow.getByRole("button", { name: "Quitar" }).click();
    await expect(
      page
        .getByRole("status")
        .filter({ hasText: "El método se quitó" })
        .or(page.getByRole("region", { name: "Confirmá tu identidad" })),
    ).toBeVisible({ timeout: 10_000 });
  });
  await expect(factors).not.toContainText("Passkey del recorrido");
  await shot(page, "cuenta-metodo-quitado");
  await p.check("mi cuenta: factores", { allowHttp: [/^(401|403|409) /, /^4\d\d /] });
});

test("Mi cuenta: sesiones (cerrar una y las demás), contraseña y cierre de sesión", async ({
  page,
  browser,
}) => {
  const p = probe(page);
  await login(page);
  const other = await browser.newContext({ locale: "es-AR" });
  const second = await other.newPage();
  await login(second);
  await page.reload();
  const sessions = page.getByRole("list", { name: "Sesiones abiertas" });
  await expect.poll(() => sessions.getByRole("listitem").count()).toBeGreaterThanOrEqual(2);
  await shot(page, "cuenta-dos-sesiones");
  await retryOnStepUp(page, async () => {
    await page.getByRole("button", { name: "Cerrar las demás sesiones" }).click();
    await expect(
      page
        .getByRole("status")
        .filter({ hasText: "Cerramos la sesión" })
        .or(page.getByRole("region", { name: "Confirmá tu identidad" })),
    ).toBeVisible({ timeout: 10_000 });
  });
  await expect(sessions.getByRole("listitem")).toHaveCount(1);
  // la otra sesión ya no sirve
  await second.reload();
  await expect(second.getByRole("heading", { level: 1, name: "Mi cuenta" })).toHaveCount(0, {
    timeout: 15_000,
  });
  await other.close();
  // cambio de contraseña (step-up si corresponde)
  await retryOnStepUp(page, async () => {
    await page.getByLabel("Contraseña actual").fill(PASSWORD);
    await page.getByLabel("Contraseña nueva").fill(NEXT);
    await pace("password");
    await page.getByRole("button", { name: "Cambiar contraseña" }).click();
    await expect(
      page
        .getByRole("status")
        .filter({ hasText: "Cambiaste tu contraseña" })
        .or(page.getByRole("region", { name: "Confirmá tu identidad" })),
    ).toBeVisible({ timeout: 10_000 });
  });
  await shot(page, "cuenta-contrasena-cambiada");
  // cerrar la sesión actual desde la lista = cerrar sesión
  await page.getByRole("button", { name: "Cerrar", exact: true }).first().click();
  await expect(page.getByRole("heading", { name: "Sesión cerrada" })).toBeVisible();
  await shot(page, "cuenta-logout");
  await p.check("mi cuenta: sesiones y contraseña", { allowHttp: [/^4\d\d /] });
});
