// login-ui hospedado: idiomas, errores de login, registro, recuperación, verificación de correo,
// términos, aviso de nombre faltante y pantallas sueltas (sin interacción, logout, error, device).
import { type Page } from "@playwright/test";
import { expect, test } from "./support/fixtures";
import { pendingRestart } from "./support/admin";
import { BASE, RUN_ID, issueToken, pace, probe, settle, shot } from "./support/helpers";

const FRESH = `walk.${RUN_ID}@example.com`;
const FRESH_PASSWORD = "Walkthrough-pass-2026-xyz";

/** Abre la consola (`/`) sin sesión: el BFF redirige al login hospedado con `interaction_id`. */
async function openLogin(page: Page): Promise<void> {
  await page.goto("/");
  await page.waitForURL(/\/login\?interaction_id=/);
  await expect(page.getByRole("heading", { name: "Iniciar sesión" })).toBeVisible();
}

async function fillLogin(page: Page, email: string, password: string): Promise<void> {
  await page.getByLabel("Correo electrónico").fill(email);
  await page.getByLabel("Contraseña").fill(password);
  await page.getByRole("button", { name: "Ingresar", exact: true }).click();
}

test("login en es/en/pt con el selector de idioma", async ({ page }) => {
  const p = probe(page);
  await openLogin(page);
  await settle(page);
  await shot(page, "login-es");
  await page.getByLabel("Idioma").selectOption("en");
  await expect(page.getByRole("heading", { name: "Sign in" })).toBeVisible();
  await shot(page, "login-en");
  await page.getByLabel("Language").selectOption("pt");
  await expect(page.getByRole("heading", { name: "Entrar" })).toBeVisible();
  await shot(page, "login-pt");
  // El idioma elegido sobrevive a navegar a otra pantalla y volver.
  await page.getByRole("link", { name: /Criar uma conta/i }).click();
  await expect(page.getByRole("heading", { name: /Criar uma conta/i })).toBeVisible();
  await shot(page, "registro-pt");
  await page.getByRole("link", { name: /Voltar/i }).click();
  await expect(page.getByRole("heading", { name: "Entrar" })).toBeVisible();
  await page.getByLabel("Idioma").selectOption("es");
  await expect(page.getByRole("heading", { name: "Iniciar sesión" })).toBeVisible();
  await p.check("login i18n", { allowHttp: [/^401 GET .*\/v1\/(me|session\/csrf)/] });
});

test("registro: crear cuenta y volver al login; recuperación de contraseña y volver", async ({
  page,
}) => {
  const p = probe(page);
  await openLogin(page);
  await page.getByRole("link", { name: "Crear una cuenta" }).click();
  await expect(page.getByRole("heading", { name: "Crear una cuenta" })).toBeVisible();
  await shot(page, "registro");
  // Volver: el enlace conserva la interacción (antes iba a /login a secas y fallaba).
  await page.getByRole("link", { name: "Volver a iniciar sesión" }).click();
  await expect(page).toHaveURL(/\/login\?interaction_id=/);
  await expect(page.getByRole("heading", { name: "Iniciar sesión" })).toBeVisible();
  await page.getByRole("link", { name: "Olvidé mi contraseña" }).click();
  await expect(page.getByRole("heading", { name: "Recuperar contraseña" })).toBeVisible();
  await shot(page, "recuperar-contrasena");
  await page.getByLabel("Correo electrónico").fill("ana.gomez@example.com");
  await page.getByRole("button", { name: "Enviar enlace" }).click();
  await expect(page.getByRole("status")).toBeVisible();
  await shot(page, "recuperar-contrasena-enviado");
  await page.getByRole("link", { name: "Volver a iniciar sesión" }).click();
  await expect(page.getByRole("heading", { name: "Iniciar sesión" })).toBeVisible();
  await p.check("registro y recuperación", { allowHttp: [/^401 GET .*\/v1\/(me|session\/csrf)/] });
});

test("cuenta nueva: registro, verificación de correo, aviso de nombre y Mi cuenta", async ({
  page,
}, info) => {
  const p = probe(page);
  await openLogin(page);
  await page.getByRole("link", { name: "Crear una cuenta" }).click();
  await page.getByLabel("Correo electrónico").fill(FRESH);
  await page.getByLabel("Contraseña", { exact: true }).fill(FRESH_PASSWORD);
  const checks = page.getByRole("group").getByRole("checkbox");
  for (let i = 0; i < (await checks.count()); i += 1) await checks.nth(i).check();
  await shot(page, "registro-completo");
  await page.getByRole("button", { name: "Crear cuenta" }).click();
  await expect(page.getByRole("status")).toBeVisible();
  await shot(page, "registro-enviado");

  // El proveedor `console` no registra los códigos: se emite el token como lo haría el servidor.
  const token = issueToken(FRESH, "email_verification");
  await page.goto(`/verify-email?tenant=demo&token=${token}`);
  await expect(page.getByRole("heading", { name: "Verificar correo" })).toBeVisible();
  await settle(page);
  await shot(page, "verificar-correo");
  const reused = await page.request.post("/v1/tenants/demo/verify-email", {
    data: { token },
    headers: { Origin: BASE },
    failOnStatusCode: false,
  });
  expect([200, 202, 204, 400, 404]).toContain(reused.status()); // el segundo uso no debe dar 5xx

  await pace("bff-login");
  await page.goto("/account");
  await page.waitForURL(/\/login\?interaction_id=/);
  await fillLogin(page, FRESH, FRESH_PASSWORD);
  // Los documentos obligatorios ya se aceptaron al registrarse: no vuelve a pedir los términos.
  await expect(page.getByRole("heading", { name: "Antes de continuar" })).toBeVisible();
  await shot(page, "aviso-nombre-faltante");
  // F7: el enlace de la acción tiene estilo de botón, sin subrayado
  const complete = page.getByRole("link", { name: "Completar mi nombre" });
  const decoration = await complete.evaluate((el) => getComputedStyle(el).textDecorationLine);
  if (decoration !== "none") {
    pendingRestart(info, "F7: 'Completar mi nombre' con estilo de botón sin subrayado");
  }
  await complete.click();
  await expect(page.getByRole("heading", { level: 1, name: "Mi cuenta" })).toBeVisible();
  await p.check("cuenta nueva", {
    allowHttp: [/^401 GET .*\/v1\/(me|session\/csrf)/, /^4\d\d /],
  });
});

test("reset de contraseña con el enlace y login con la clave nueva", async ({ page }) => {
  const p = probe(page);
  const next = "Walkthrough-nueva-2026-abc";
  const token = issueToken(FRESH, "password_reset");
  await page.goto(`/reset?tenant=demo&token=${token}`);
  await expect(page.getByRole("heading", { name: /contraseña/i })).toBeVisible();
  await shot(page, "reset-con-enlace");
  await page.getByLabel(/Contraseña nueva|Nueva contraseña/i).fill(next);
  await page.getByRole("button", { name: /Cambiar|Guardar|Restablecer/ }).click();
  await expect(page.getByRole("status")).toBeVisible();
  await shot(page, "reset-hecho");
  await pace("bff-login");
  await page.goto("/account");
  await page.waitForURL(/\/login\?interaction_id=/);
  await fillLogin(page, FRESH, next);
  const later = page.getByRole("button", { name: "Más tarde" });
  await expect(later.or(page.getByRole("heading", { level: 1, name: "Mi cuenta" }))).toBeVisible();
  if (await later.isVisible()) await later.click();
  await expect(page.getByRole("heading", { level: 1, name: "Mi cuenta" })).toBeVisible();
  await p.check("reset", { allowHttp: [/^401 GET .*\/v1\/(me|session\/csrf)/] });
});

test("pantallas sueltas: sin interacción, enlace inválido, logout, error y device", async ({
  page,
}) => {
  const p = probe(page);
  await page.goto("/login");
  await expect(
    page.getByRole("heading", { name: "Iniciá sesión desde la aplicación" }),
  ).toBeVisible();
  await shot(page, "login-sin-interaccion");
  await page.goto("/verify-email?token=invalido");
  await expect(page.getByText("El enlace no es válido o ya venció.")).toBeVisible();
  await shot(page, "verificar-correo-invalido");
  await page.goto("/logout");
  await expect(page.getByRole("heading", { name: "Sesión cerrada" })).toBeVisible();
  await shot(page, "logout");
  await page.goto("/error");
  await expect(page.getByRole("heading", { name: "Algo salió mal" })).toBeVisible();
  await shot(page, "error");
  await page.goto("/device");
  await expect(page.getByRole("heading", { name: "Conectar un dispositivo" })).toBeVisible();
  await shot(page, "device");
  await page.getByLabel("Código del dispositivo").fill("ZZZZ-ZZZZ");
  await page.getByRole("button", { name: "Continuar" }).click();
  await settle(page);
  await shot(page, "device-codigo-invalido");
  await p.check("pantallas sueltas", { allowHttp: [/^4\d\d /] });
});
