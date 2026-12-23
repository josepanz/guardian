// Exportaciones CSV de TODAS las pantallas que las ofrecen (se descubren recorriendo el menú), y el
// mantenimiento: purga bajo demanda de filas vencidas, verificación de master keys y de la cadena de
// auditoría con sus filtros.
import { type BrowserContext, type Page } from "@playwright/test";
import { readFileSync } from "node:fs";
import { expect, test } from "./support/fixtures";
import { act, loginAdmin } from "./support/admin";
import { settle, shot, type Probe } from "./support/helpers";
import { ROUTES } from "./support/routes";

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

test("exportar CSV en cada pantalla que lo ofrece: archivo .csv con encabezado y sin secretos", async () => {
  const exported: string[] = [];
  for (const r of ROUTES) {
    await page.goto(r.path);
    await settle(page, 300);
    const buttons = page.getByRole("button", { name: /^Exportar CSV/ });
    const n = await buttons.count();
    for (let i = 0; i < n; i++) {
      const button = buttons.nth(i);
      if (!(await button.isVisible()) || !(await button.isEnabled())) continue;
      const download = page.waitForEvent("download", { timeout: 60_000 }).catch(() => undefined);
      await button.click();
      const file = await download;
      if (file === undefined) {
        // Con un log muy grande la exportación pagina rápido y el límite de pedidos corta (429): se anota
        // y se sigue; cualquier otro motivo sí es un fallo.
        const limited = await page
          .getByRole("alert")
          .filter({ hasText: /Demasiados intentos/ })
          .isVisible();
        expect(limited, `${r.path}: la exportación no descargó ni dio el aviso de límite`).toBe(
          true,
        );
        console.log(`EXPORTACIÓN LIMITADA POR RATE LIMIT: ${r.path}#${String(i)}`);
        continue;
      }
      expect(file.suggestedFilename(), r.path).toMatch(/\.csv$/);
      const path = await file.path();
      const text = readFileSync(path, "utf8");
      expect(text.split("\n")[0]?.length ?? 0, `${r.path} sin encabezado`).toBeGreaterThan(3);
      // nunca secretos ni hashes en una exportación
      expect(text, `${r.path} exporta material secreto`).not.toMatch(
        /argon2|passwordHash|client_secret|gcs1_|gdn_live_|-----BEGIN/i,
      );
      exported.push(`${r.path}#${String(i)}`);
    }
  }
  console.log(`CSV exportados: ${exported.join(", ")}`);
  expect(exported.length).toBeGreaterThanOrEqual(3);
  await p.check("exportaciones CSV", noop);
});

test("mantenimiento: purga bajo demanda y verificación de master keys y de la cadena de auditoría", async () => {
  await page.goto("/maintenance");
  await act(page, async () => {
    await page.getByRole("button", { name: "Purgar ahora" }).click();
    const confirm = page.getByRole("button", { name: "Purgar", exact: true });
    if (await confirm.isVisible().catch(() => false)) await confirm.click();
    await expect(
      page.getByRole("status").filter({ hasText: /Purga ejecutada|otro proceso/ }),
    ).toBeVisible({ timeout: 10_000 });
  });
  await shot(page, "mantenimiento-purga");
  await page.goto("/master-keys");
  await page.getByRole("button", { name: "Verificar master keys" }).click();
  await settle(page);
  await shot(page, "master-keys-verificadas-2");
  await page.goto("/audit");
  await page.getByRole("button", { name: "Verificar cadena" }).click();
  await expect(page.getByRole("status").first()).toBeVisible();
  await shot(page, "auditoria-cadena-verificada");
  await p.check("mantenimiento", noop);
});
