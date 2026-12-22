// Reglas de email (ruleset, reglas, probar un email, política de alias, kill switch, borrar y
// restaurar), captcha (sitio, configuración con revisión y motivo, rotaciones, modos) y política
// de login.
import { type BrowserContext, type Page } from "@playwright/test";
import { expect, test } from "./support/fixtures";
import { act, expectNoticeOrPending, loginAdmin } from "./support/admin";
import { confirmDelete, includeDeleted } from "./support/admin-ui";
import { RUN_ID, settle, shot, type Probe } from "./support/helpers";

const noop = { allowHttp: [/^4\d\d /] };
const CODE = `walk-rs-${RUN_ID}`;
const SITE = `walk-captcha-${RUN_ID}`;

let context: BrowserContext;
let page: Page;
let p: Probe;

test.beforeAll(async ({ browser }) => {
  ({ context, page, p } = await loginAdmin(browser));
});
test.afterAll(async () => {
  await context.close();
});

test("reglas de email: ruleset, regla, probar un email, alias, suspender y reactivar", async ({}, info) => {
  await page.goto("/email-rules");
  await act(page, async () => {
    await page.getByRole("textbox", { name: "Código (slug)" }).fill(CODE);
    await page.getByRole("textbox", { name: "Nombre", exact: true }).fill("Walk ruleset");
    await page
      .getByRole("combobox", { name: "Modo", exact: true })
      .last()
      .selectOption({ index: 1 });
    await page.getByRole("button", { name: "Crear ruleset" }).click();
    await expect(page.getByRole("status").filter({ hasText: /Ruleset creado/ })).toBeVisible({
      timeout: 6000,
    });
  });
  await page.getByRole("button", { name: `Abrir ${CODE}`, exact: true }).click();
  await expect(
    page.getByRole("heading", { name: new RegExp(`Ruleset Walk ruleset \\(${CODE}\\)`) }),
  ).toBeVisible();
  await shot(page, "reglas-email-detalle");
  // nueva regla: bloquear el dominio example.org
  await act(page, async () => {
    await page.getByRole("combobox", { name: "Objetivo" }).last().selectOption("domain");
    await page.getByRole("combobox", { name: "Operador" }).last().selectOption("equals");
    await page.getByRole("textbox", { name: "Patrón", exact: true }).fill("bloqueado.example.org");
    await page.getByRole("combobox", { name: "Efecto" }).last().selectOption("deny");
    await page.getByRole("textbox", { name: /^Motivo/ }).fill("recorrido de QA");
    await page.getByRole("button", { name: "Crear regla" }).click();
    await expect(page.getByRole("status").filter({ hasText: /Regla creada/ })).toBeVisible({
      timeout: 6000,
    });
  });
  await shot(page, "reglas-email-regla-creada");
  // probar un email
  await page.getByRole("textbox", { name: "Email a probar" }).fill("alguien@bloqueado.example.org");
  await page.getByRole("button", { name: "Probar", exact: true }).click();
  await expect(page.getByTestId("test-result")).toContainText("bloqueado");
  await shot(page, "reglas-email-probar");
  // desactivar/activar la regla y borrar/restaurar
  await page.getByRole("button", { name: "Desactivar regla bloqueado.example.org" }).click();
  await expect(
    page.getByRole("button", { name: "Activar regla bloqueado.example.org" }),
  ).toBeVisible();
  await page.getByRole("button", { name: "Activar regla bloqueado.example.org" }).click();
  await page.getByRole("button", { name: "Eliminar regla bloqueado.example.org" }).click();
  await page.getByRole("button", { name: "Confirmar" }).click();
  await expect(
    page
      .getByRole("button", { name: "Restaurar regla bloqueado.example.org" })
      .or(page.getByText("El ruleset no tiene reglas.")),
  ).toBeVisible();
  // política de alias y kill switch
  await act(page, async () => {
    await page
      .getByRole("combobox", { name: /Política de alias/ })
      .last()
      .selectOption("deny");
    await page.getByRole("button", { name: "Guardar política de alias" }).click();
    await page.getByRole("combobox", { name: /Política de alias/ }).waitFor();
  });
  await expectNoticeOrPending(
    page,
    info,
    /Política de alias guardada/,
    "aviso al guardar la política de alias (el panel se remonta)",
  );
  await expect(page.getByText("Política de alias: Rechazar alias")).toBeVisible();
  await page.getByRole("button", { name: "Suspender", exact: true }).click();
  await expect(page.getByRole("status").filter({ hasText: /Ruleset suspendido/ })).toBeVisible();
  await shot(page, "reglas-email-suspendido");
  await page.getByRole("button", { name: "Reactivar", exact: true }).click();
  await expect(page.getByRole("status").filter({ hasText: /Ruleset reactivado/ })).toBeVisible();
  await p.check("reglas de email", noop);
});

test("reglas de email: exportar CSV, borrar y restaurar el ruleset", async ({}, info) => {
  await page.goto("/email-rules");
  await page.getByRole("button", { name: `Abrir ${CODE}`, exact: true }).click();
  const download = page.waitForEvent("download");
  await page.getByRole("button", { name: "Exportar CSV" }).first().click();
  expect((await download).suggestedFilename()).toMatch(/\.csv$/);
  await page.getByRole("button", { name: "Volver a los rulesets" }).click();
  await page.getByRole("button", { name: `Abrir ${CODE}`, exact: true }).click();
  await confirmDelete(page, `Eliminar ruleset ${CODE}`);
  await expectNoticeOrPending(
    page,
    info,
    /Ruleset eliminado/,
    "aviso al eliminar un ruleset (vuelve a la lista)",
  );
  await includeDeleted(page, true);
  await act(page, async () => {
    await page.getByRole("button", { name: `Restaurar ruleset ${CODE}`, exact: true }).click();
    await expect(page.getByRole("status").filter({ hasText: /Ruleset restaurado/ })).toBeVisible({
      timeout: 6000,
    });
  });
  await includeDeleted(page, false);
  await page.getByRole("button", { name: `Abrir ${CODE}`, exact: true }).click();
  await confirmDelete(page, `Eliminar ruleset ${CODE}`);
  await p.check("reglas de email: exportar y ciclo de vida", noop);
});

test("captcha: sitio, rotar secreta y sitekey, configurar (revisión + motivo), borrar y restaurar", async () => {
  await page.goto("/captcha");
  await act(page, async () => {
    await page.getByLabel("Nombre del sitio").fill(SITE);
    await page
      .getByLabel("Hosts permitidos (separados por coma)", { exact: true })
      .fill("app.example.com");
    await page.getByRole("button", { name: "Crear sitio" }).click();
    await expect(
      page.getByRole("region", { name: new RegExp(`Secreta del sitio ${SITE}`) }),
    ).toBeVisible({
      timeout: 6000,
    });
  });
  await page
    .getByRole("region", { name: new RegExp(`Secreta del sitio ${SITE}`) })
    .getByRole("button", { name: "Ya lo guardé" })
    .click();
  await act(page, async () => {
    await page.getByRole("button", { name: `Rotar secreta de ${SITE}`, exact: true }).click();
    await expect(
      page.getByRole("region", { name: new RegExp(`Secreta nueva de ${SITE}`) }),
    ).toBeVisible({
      timeout: 6000,
    });
  });
  await page
    .getByRole("region", { name: new RegExp(`Secreta nueva de ${SITE}`) })
    .getByRole("button", { name: "Ya lo guardé" })
    .click();
  await act(page, async () => {
    await page.getByRole("button", { name: `Rotar sitekey de ${SITE}`, exact: true }).click();
    await expect(page.getByRole("status").filter({ hasText: /Sitekey rotada/ })).toBeVisible({
      timeout: 6000,
    });
  });
  // configuración del sitio
  await page
    .getByRole("link", { name: `Configurar ${SITE}`, exact: true })
    .or(page.getByRole("button", { name: `Configurar ${SITE}`, exact: true }))
    .click();
  await expect(
    page.getByRole("heading", { name: "Configuración del sitio de captcha" }),
  ).toBeVisible();
  await settle(page);
  await shot(page, "captcha-config");
  await page.getByRole("spinbutton", { name: "Puntos de riesgo por fallo" }).fill("25");
  await page.getByLabel("Ligar desafío y token a la IP del cliente").check();
  await page.getByRole("button", { name: "Revisar cambios" }).click();
  await expect(page.getByText("Cambios a guardar")).toBeVisible();
  await shot(page, "captcha-config-revision");
  await act(page, async () => {
    await page.getByLabel("Motivo del cambio (obligatorio)").fill("recorrido de QA");
    await page.getByRole("button", { name: "Confirmar y guardar" }).click();
    await expect(
      page.getByRole("status").filter({ hasText: /Configuración guardada/ }),
    ).toBeVisible({
      timeout: 6000,
    });
  });
  await shot(page, "captcha-config-guardada");
  await page
    .getByRole("link", { name: "Volver a sitios" })
    .or(page.getByRole("button", { name: "Volver a sitios" }))
    .click();
  await confirmDelete(page, `Eliminar sitio ${SITE}`);
  await expect(page.getByRole("status").filter({ hasText: /Sitio eliminado/ })).toBeVisible();
  await includeDeleted(page, true);
  await act(page, async () => {
    await page.getByRole("button", { name: `Restaurar ${SITE}`, exact: true }).click();
    await expect(page.getByRole("status").filter({ hasText: /Sitio restaurado/ })).toBeVisible({
      timeout: 6000,
    });
  });
  await includeDeleted(page, false);
  await confirmDelete(page, `Eliminar sitio ${SITE}`);
  await p.check("captcha", noop);
});

test("política de login: editar y guardar (con step-up) y volver al valor de entorno", async () => {
  await page.goto("/login-policy");
  await settle(page);
  const field = page.getByLabel("Intentos fallidos antes de bloquear");
  await field.fill("7");
  await act(page, async () => {
    await page.getByRole("button", { name: "Guardar política del tenant" }).click();
    await expect(page.getByRole("status").filter({ hasText: /Política guardada/ })).toBeVisible({
      timeout: 6000,
    });
  });
  await shot(page, "politica-login-guardada");
  await field.fill("");
  await act(page, async () => {
    await page.getByRole("button", { name: "Guardar política del tenant" }).click();
    await expect(page.getByRole("status").filter({ hasText: /Política guardada/ })).toBeVisible({
      timeout: 6000,
    });
  });
  await p.check("política de login", noop);
});
