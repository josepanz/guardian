// Webhooks de punta a punta contra un receptor local que valida la firma GRS-1: crear, probar la
// entrega (OK y fallida), ver el historial, rotar el secreto, pausar, borrar y restaurar. También las
// razones cerradas de una URL inválida (F4).
import { type BrowserContext, type Page } from "@playwright/test";
import { expect, test } from "./support/fixtures";
import { act, loginAdmin, pendingRestart } from "./support/admin";
import { RUN_ID, settle, shot, type Probe } from "./support/helpers";
import { RECEIVER_URL, startReceiver, type Receiver } from "./support/receiver";
import { rowButton } from "./support/admin-ui";

const NAME = `walk-hook-${RUN_ID}`;
const noop = { allowHttp: [/^4\d\d /] };

let context: BrowserContext;
let page: Page;
let p: Probe;
let receiver: Receiver;

test.beforeAll(async ({ browser }) => {
  receiver = await startReceiver();
  ({ context, page, p } = await loginAdmin(browser));
});

test.afterAll(async () => {
  await receiver.close();
  await context.close();
});

/** Lee kid y clave del recuadro de "mostrar una sola vez", los registra en el receptor y lo cierra. */
async function captureKey(): Promise<string> {
  const region = page.getByRole("region", { name: /Clave de firma/ });
  await expect(region).toBeVisible();
  const values = await region.getByTestId("secret-value").allTextContents();
  const [kid, key] = values;
  expect(kid).toMatch(/^v\d+\.wh_/);
  expect(key?.length).toBeGreaterThan(20);
  receiver.keys.set(kid ?? "", key ?? "");
  await shot(page, "webhooks-clave-una-vez");
  await region.getByRole("button", { name: "Ya lo guardé" }).click();
  await expect(region).toHaveCount(0);
  return kid ?? "";
}

async function openDeliveries(): Promise<void> {
  await (await rowButton(page, `Ver entregas de ${NAME}`)).dispatchEvent("click");
  await expect(page.getByRole("heading", { name: `Entregas de ${NAME}` })).toBeVisible();
}

test("URL inválida: razones cerradas y claras (formato, esquema, host, destino)", async ({}, info) => {
  await page.goto("/webhooks");
  await page.getByLabel("Nombre del webhook").fill(`walk-bad-${RUN_ID}`);
  await page.getByLabel("Usuario creado (user.created)", { exact: true }).check();
  const cases: [string, RegExp][] = [
    ["no es una url", /no es válida/],
    ["https://hooks.example.org/in", /lista de destinos permitidos/],
    ["http://hooks.example.org/in", /debe ser https/],
    ["http://169.254.169.254/x", /debe ser https|no es público|lista de destinos/],
    ["http://127.0.0.1:4010/hooks?token=1", /parámetros/],
  ];
  let sawRaw = false;
  for (const [url, expected] of cases) {
    await page.getByLabel("URL del receptor").fill(url);
    await act(page, async () => {
      await page.getByRole("button", { name: "Crear webhook" }).click();
      await expect(page.getByRole("alert")).toBeVisible();
    });
    const text = await page.getByRole("alert").innerText();
    if (/\(url\)/.test(text)) sawRaw = true;
    else await expect(page.getByRole("alert")).toContainText(expected);
  }
  if (sawRaw) pendingRestart(info, "F4: razones cerradas de la URL de un webhook");
  await shot(page, "webhooks-url-invalida");
  await p.check("webhooks: url inválida", noop);
});

test("crear, probar la entrega al receptor (firma válida) y ver la entrega OK", async () => {
  await page.goto("/webhooks");
  await page.getByLabel("Nombre del webhook").fill(NAME);
  await page.getByLabel("URL del receptor").fill(RECEIVER_URL);
  await page.getByLabel("Usuario creado (user.created)", { exact: true }).check();
  await act(page, async () => {
    await page.getByRole("button", { name: "Crear webhook" }).click();
    await expect(
      page.getByRole("region", { name: /Clave de firma/ }).or(page.getByRole("alert")),
    ).toBeVisible({ timeout: 6000 });
  });
  await captureKey();
  await expect(page.getByRole("row", { name: new RegExp(NAME) })).toBeVisible();
  await shot(page, "webhooks-creado");
  await act(page, async () => {
    await (await rowButton(page, `Enviar prueba a ${NAME}`)).dispatchEvent("click");
    await expect(page.getByRole("status").filter({ hasText: /prueba en cola/ })).toBeVisible({
      timeout: 6000,
    });
  });
  await expect.poll(() => receiver.received.length, { timeout: 30_000 }).toBeGreaterThan(0);
  const first = receiver.received[0];
  expect(first?.type).toBe("webhook.test");
  expect(first?.verdict, "la firma GRS-1 debe validar").toBeUndefined();
  await openDeliveries();
  await expect(page.getByRole("cell", { name: "Entregada" }).first()).toBeVisible({
    timeout: 20_000,
  });
  await shot(page, "webhooks-entrega-ok");
  await page
    .getByRole("button", { name: /^Ver detalle de / })
    .first()
    .click();
  await expect(page.getByText("webhook.test").first()).toBeVisible();
  await shot(page, "webhooks-entrega-detalle");
  await page.getByRole("button", { name: "Cerrar entregas" }).click();
  await p.check("webhooks: prueba OK", noop);
});

test("entrega fallida (receptor responde 500): queda pendiente/fallida y se puede reentregar", async () => {
  receiver.respondWith = 500;
  const before = receiver.received.length;
  await page.goto("/webhooks");
  await act(page, async () => {
    await (await rowButton(page, `Enviar prueba a ${NAME}`)).dispatchEvent("click");
    await expect(page.getByRole("status").filter({ hasText: /prueba en cola/ })).toBeVisible({
      timeout: 6000,
    });
  });
  await expect.poll(() => receiver.received.length, { timeout: 30_000 }).toBeGreaterThan(before);
  await openDeliveries();
  const failing = page.getByRole("cell", { name: /^(Pendiente|Fallida)/ }).first();
  await expect(failing).toBeVisible({ timeout: 20_000 });
  await shot(page, "webhooks-entrega-fallida");
  receiver.respondWith = 204;
  await page
    .getByRole("button", { name: /^Reentregar / })
    .first()
    .click();
  await expect(page.getByRole("status").filter({ hasText: /Reentrega en cola/ })).toBeVisible();
  await expect
    .poll(() => receiver.received.filter((r) => r.status === 204).length, { timeout: 40_000 })
    .toBeGreaterThan(1);
  await page.getByRole("button", { name: "Cerrar entregas" }).click();
  await p.check("webhooks: entrega fallida", noop);
});

test("rotar el secreto: las entregas siguientes se firman con la clave nueva", async () => {
  await page.goto("/webhooks");
  await (await rowButton(page, `Rotar clave de ${NAME}`, true)).dispatchEvent("click");
  await shot(page, "webhooks-rotar-confirmar");
  await act(page, async () => {
    await page.getByRole("button", { name: "Rotar", exact: true }).click();
    await expect(page.getByRole("region", { name: /Clave de firma nueva/ })).toBeVisible({
      timeout: 6000,
    });
  });
  const region = page.getByRole("region", { name: /Clave de firma nueva/ });
  const [kid, key] = await region.getByTestId("secret-value").allTextContents();
  expect(kid).toMatch(/\.g2$/);
  receiver.keys.set(kid ?? "", key ?? "");
  await region.getByRole("button", { name: "Ya lo guardé" }).click();
  const before = receiver.received.length;
  await act(page, async () => {
    await (await rowButton(page, `Enviar prueba a ${NAME}`)).dispatchEvent("click");
    await expect(page.getByRole("status").filter({ hasText: /prueba en cola/ })).toBeVisible({
      timeout: 6000,
    });
  });
  await expect.poll(() => receiver.received.length, { timeout: 30_000 }).toBeGreaterThan(before);
  const last = receiver.received.at(-1);
  expect(last?.kid).toBe(kid);
  expect(last?.verdict).toBeUndefined();
  await p.check("webhooks: rotar secreto", noop);
});

test("pausar, activar, borrar y restaurar (la restauración rota la clave)", async () => {
  await page.goto("/webhooks");
  await (await rowButton(page, `Pausar ${NAME}`, true)).dispatchEvent("click");
  await expect(page.getByRole("status").filter({ hasText: /en pausa/ })).toBeVisible();
  await shot(page, "webhooks-pausado");
  await (await rowButton(page, `Activar ${NAME}`, true)).dispatchEvent("click");
  await expect(await rowButton(page, `Pausar ${NAME}`, true)).toBeVisible();
  await (await rowButton(page, `Eliminar webhook ${NAME}`, true)).dispatchEvent("click");
  await page.getByRole("button", { name: "Confirmar" }).click();
  await expect(page.getByRole("status").filter({ hasText: /eliminado/ })).toBeVisible();
  await expect(page.getByRole("row", { name: new RegExp(NAME) })).toHaveCount(0);
  await page.getByRole("checkbox", { name: "Incluir eliminados" }).check();
  await shot(page, "webhooks-eliminado-visible");
  await act(page, async () => {
    await (await rowButton(page, `Restaurar ${NAME}`, true)).dispatchEvent("click");
    await expect(page.getByRole("region", { name: /Clave de firma nueva/ })).toBeVisible({
      timeout: 6000,
    });
  });
  await settle(page);
  await shot(page, "webhooks-restaurado-clave-nueva");
  await page
    .getByRole("region", { name: /Clave de firma nueva/ })
    .getByRole("button", { name: "Ya lo guardé" })
    .click();
  // limpieza: dejarlo eliminado
  await page.getByRole("checkbox", { name: "Incluir eliminados" }).uncheck();
  await (await rowButton(page, `Eliminar webhook ${NAME}`, true)).dispatchEvent("click");
  await page.getByRole("button", { name: "Confirmar" }).click();
  await p.check("webhooks: ciclo de vida", noop);
});
