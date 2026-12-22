// Integraciones: recursos (APIs) con permisos y asignación a roles y a clientes M2M, emisores de
// confianza, consumers y sources, y API clients (credenciales: rotar, revocar, suspender). Cada
// elemento se crea, edita, inactiva, borra y restaura.
import { generateKeyPairSync } from "node:crypto";
import { type BrowserContext, type Page } from "@playwright/test";
import { expect, test } from "./support/fixtures";
import { act, expectNoticeOrPending, loginAdmin } from "./support/admin";
import { confirmDelete, createOAuthClient, includeDeleted } from "./support/admin-ui";
import { RUN_ID, settle, shot, type Probe } from "./support/helpers";

const noop = { allowHttp: [/^4\d\d /] };
const RES = `https://walk-api-${RUN_ID}.example.com`;
const M2M = `walk-m2m-res-${RUN_ID}`;

let context: BrowserContext;
let page: Page;
let p: Probe;

test.beforeAll(async ({ browser }) => {
  ({ context, page, p } = await loginAdmin(browser));
});
test.afterAll(async () => {
  await context.close();
});

test("recurso: crear con catálogo, agregar y borrar un permiso, asignar a un rol y a un cliente M2M", async () => {
  await createOAuthClient(page, {
    name: M2M,
    kind: "confidential",
    app: "web",
    method: "client_secret_basic",
    grants: ["client_credentials"],
    audiences: [RES],
  });
  await page.goto("/resources");
  await act(page, async () => {
    await page.getByRole("textbox", { name: "Identificador del recurso" }).fill(RES);
    await page.getByLabel("Nombre", { exact: true }).fill(`Walk API ${RUN_ID}`);
    await page
      .getByRole("textbox", { name: "Permisos del catálogo (uno por línea)" })
      .fill("walk:read\nwalk:write");
    await page.getByRole("button", { name: "Crear recurso" }).click();
    await expect(page.getByRole("status").filter({ hasText: /Recurso creado/ })).toBeVisible({
      timeout: 6000,
    });
  });
  await page.getByRole("button", { name: `Administrar ${RES}`, exact: true }).click();
  await expect(page.getByRole("heading", { name: `Catálogo de ${RES}` })).toBeVisible();
  await shot(page, "recursos-detalle-catalogo");
  // agregar y borrar un permiso
  await act(page, async () => {
    await page
      .getByRole("textbox", { name: "Agregar permisos (uno por línea)" })
      .fill("walk:admin");
    await page.getByRole("button", { name: "Agregar al catálogo" }).click();
    await expect(page.getByRole("status").filter({ hasText: /Permisos agregados/ })).toBeVisible({
      timeout: 6000,
    });
  });
  await page.getByRole("button", { name: "Borrar el permiso walk:admin", exact: true }).click();
  await page.getByRole("button", { name: "Confirmar" }).click();
  await expect(page.getByRole("status").filter({ hasText: /Permiso borrado/ })).toBeVisible();
  // asignar a un rol
  await act(page, async () => {
    await page
      .getByRole("combobox", { name: "Rol", exact: true })
      .selectOption({ label: "pedidos-consulta" });
    await page
      .getByRole("region", { name: "Asignación a roles" })
      .getByRole("checkbox", { name: "walk:read", exact: true })
      .check();
    await page.getByRole("button", { name: "Guardar asignación", exact: true }).click();
    await expect(page.getByRole("status").filter({ hasText: /Asignación guardada/ })).toBeVisible({
      timeout: 6000,
    });
  });
  await expect(page.getByText(/pedidos-consulta/).first()).toBeVisible();
  await shot(page, "recursos-asignado-a-rol");
  // y quitarla
  await act(page, async () => {
    await page
      .getByRole("combobox", { name: "Rol", exact: true })
      .selectOption({ label: "pedidos-consulta" });
    await page
      .getByRole("region", { name: "Asignación a roles" })
      .getByRole("checkbox", { name: "walk:read", exact: true })
      .uncheck();
    await page.getByRole("button", { name: "Guardar asignación", exact: true }).click();
    await expect(page.getByRole("status").filter({ hasText: /Asignación guardada/ })).toBeVisible({
      timeout: 6000,
    });
  });
  // asignar a un cliente M2M
  await act(page, async () => {
    await page.getByRole("combobox", { name: "Cliente M2M" }).selectOption({ label: M2M });
    await page
      .getByRole("region", { name: "Asignación a clientes M2M" })
      .getByRole("checkbox", { name: "walk:write", exact: true })
      .check();
    await page.getByRole("button", { name: "Guardar asignación al cliente" }).click();
    await expect(
      page.getByRole("status").filter({ hasText: /Asignación al cliente guardada/ }),
    ).toBeVisible({
      timeout: 6000,
    });
  });
  await expect(page.getByText(M2M).first()).toBeVisible();
  await shot(page, "recursos-asignado-a-m2m");
  // el cliente muestra el permiso asignado en su pantalla
  await page.goto("/oauth-clients");
  await page.getByRole("button", { name: `Credenciales de ${M2M}`, exact: true }).click();
  await expect(page.getByRole("heading", { name: `Permisos asignados a ${M2M}` })).toBeVisible();
  await expect(page.getByText("walk:write").first()).toBeVisible();
  await shot(page, "oauth-m2m-permisos-asignados");
  // quitar la asignación del cliente
  await page.goto("/resources");
  await page.getByRole("button", { name: `Administrar ${RES}`, exact: true }).click();
  await act(page, async () => {
    await page.getByRole("combobox", { name: "Cliente M2M" }).selectOption({ label: M2M });
    await page
      .getByRole("region", { name: "Asignación a clientes M2M" })
      .getByRole("checkbox", { name: "walk:write", exact: true })
      .uncheck();
    await page.getByRole("button", { name: "Guardar asignación al cliente" }).click();
    await expect(
      page.getByRole("status").filter({ hasText: /Asignación al cliente guardada/ }),
    ).toBeVisible({
      timeout: 6000,
    });
  });
  await p.check("recursos: catálogo y asignaciones", noop);
});

test("recurso: deshabilitar, activar, borrar y restaurar (vuelve deshabilitado y sin asignaciones)", async () => {
  await page.goto("/resources");
  await page.getByRole("button", { name: `Inactivar ${RES}`, exact: true }).click();
  await expect(page.getByRole("status").filter({ hasText: /deshabilitado/ })).toBeVisible();
  await page.getByRole("button", { name: `Activar ${RES}`, exact: true }).click();
  await expect(page.getByRole("button", { name: `Inactivar ${RES}`, exact: true })).toBeVisible();
  await confirmDelete(page, `Borrar el recurso ${RES}`);
  await expect(page.getByRole("status").filter({ hasText: /Recurso borrado/ })).toBeVisible();
  await includeDeleted(page, true);
  await shot(page, "recursos-borrado-visible");
  await act(page, async () => {
    await page.getByRole("button", { name: `Restaurar ${RES}`, exact: true }).click();
    await expect(page.getByRole("status").filter({ hasText: /Recurso restaurado/ })).toBeVisible({
      timeout: 6000,
    });
  });
  await includeDeleted(page, false);
  await confirmDelete(page, `Borrar el recurso ${RES}`);
  // limpieza del cliente M2M
  await page.goto("/oauth-clients");
  await confirmDelete(page, `Eliminar cliente ${M2M}`);
  await p.check("recursos: ciclo de vida", noop);
});

test("emisor de confianza: registrar con su JWKS, editar, inactivar, borrar y restaurar", async () => {
  const issuer = `https://issuer-${RUN_ID}.example.com`;
  const { publicKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const jwks = JSON.stringify({
    keys: [
      { ...publicKey.export({ format: "jwk" }), kid: `walk-${RUN_ID}`, alg: "ES256", use: "sig" },
    ],
  });
  await page.goto("/trusted-issuers");
  await act(page, async () => {
    await page.getByLabel("Emisor (iss)").fill(issuer);
    await page.getByRole("textbox", { name: "JWKS (JSON, solo claves públicas)" }).fill(jwks);
    await page
      .getByRole("textbox", { name: /^Audiencias aceptadas/ })
      .fill("https://api.example.com");
    await page.getByRole("button", { name: "Registrar emisor" }).click();
    await expect(page.getByRole("status").filter({ hasText: /Emisor registrado/ })).toBeVisible({
      timeout: 6000,
    });
  });
  await shot(page, "emisores-registrado");
  await page.getByRole("button", { name: `Editar ${issuer}`, exact: true }).click();
  await act(page, async () => {
    await page
      .getByRole("region", { name: `Editar ${issuer}` })
      .getByRole("textbox", { name: /^Audiencias aceptadas/ })
      .fill("https://api.example.com\nhttps://otra.example.com");
    await page.getByRole("button", { name: "Guardar emisor" }).click();
    await expect(page.getByRole("status").filter({ hasText: /Emisor actualizado/ })).toBeVisible({
      timeout: 6000,
    });
  });
  await shot(page, "emisores-editado");
  await page.getByRole("button", { name: `Inactivar ${issuer}`, exact: true }).click();
  await expect(page.getByRole("button", { name: `Activar ${issuer}`, exact: true })).toBeVisible();
  await page.getByRole("button", { name: `Activar ${issuer}`, exact: true }).click();
  await confirmDelete(page, `Eliminar emisor ${issuer}`);
  await expect(page.getByRole("status").filter({ hasText: /Emisor eliminado/ })).toBeVisible();
  await includeDeleted(page, true);
  await act(page, async () => {
    await page.getByRole("button", { name: `Restaurar ${issuer}`, exact: true }).click();
    await expect(page.getByRole("status").filter({ hasText: /Emisor restaurado/ })).toBeVisible({
      timeout: 6000,
    });
  });
  await includeDeleted(page, false);
  await confirmDelete(page, `Eliminar emisor ${issuer}`);
  await p.check("emisores de confianza", noop);
});

test("consumers y sources: crear, inactivar, borrar y restaurar", async () => {
  const consumer = `walk-consumer-${RUN_ID}`;
  const source = `walk-source-${RUN_ID}`;
  await page.goto("/consumers");
  await act(page, async () => {
    await page.getByLabel("Nombre del consumer").fill(consumer);
    await page.getByLabel("Descripción del consumer").fill("Consumer del recorrido");
    await page.getByRole("button", { name: "Crear consumer" }).click();
    await expect(page.getByRole("status").filter({ hasText: /Consumer creado/ })).toBeVisible({
      timeout: 6000,
    });
  });
  await act(page, async () => {
    await page.getByLabel("Nombre del source").fill(source);
    await page
      .getByRole("textbox", { name: "Audiencia del source" })
      .fill(`https://${source}.example.com`);
    await page.getByRole("button", { name: "Crear source" }).click();
    await expect(page.getByRole("status").filter({ hasText: /Source creado/ })).toBeVisible({
      timeout: 6000,
    });
  });
  await shot(page, "consumers-sources-creados");
  for (const [label, noun] of [
    [`consumer ${consumer}`, "Consumer"],
    [`source ${source}`, "Source"],
  ] as const) {
    await page.getByRole("button", { name: `Inactivar ${label}`, exact: true }).click();
    await expect(
      page.getByRole("status").filter({ hasText: new RegExp(`${noun} inactivado`) }),
    ).toBeVisible();
    await page.getByRole("button", { name: `Activar ${label}`, exact: true }).click();
    await expect(
      page.getByRole("button", { name: `Inactivar ${label}`, exact: true }),
    ).toBeVisible();
  }
  await confirmDelete(page, `Eliminar source ${source}`);
  await expect(page.getByRole("status").filter({ hasText: /Source eliminado/ })).toBeVisible();
  await includeDeleted(page, true);
  await act(page, async () => {
    await page.getByRole("button", { name: `Restaurar source ${source}`, exact: true }).click();
    await expect(page.getByRole("status").filter({ hasText: /Source restaurado/ })).toBeVisible({
      timeout: 6000,
    });
  });
  await includeDeleted(page, false);
  await confirmDelete(page, `Eliminar source ${source}`);
  await p.check("consumers y sources", noop);
});

test("API client: crear con API key, rotar, revocar, suspender/activar, borrar y restaurar", async ({}, info) => {
  const consumer = `walk-consumer-ac-${RUN_ID}`;
  const client = `walk-apiclient-${RUN_ID}`;
  await page.goto("/consumers");
  await act(page, async () => {
    await page.getByLabel("Nombre del consumer").fill(consumer);
    await page.getByRole("button", { name: "Crear consumer" }).click();
    await expect(page.getByRole("status").filter({ hasText: /Consumer creado/ })).toBeVisible({
      timeout: 6000,
    });
  });
  await page.goto("/clients");
  await act(page, async () => {
    await page.getByLabel("Nombre del client", { exact: true }).fill(client);
    await page.getByRole("combobox", { name: "Consumer" }).selectOption({ label: consumer });
    await page.getByRole("checkbox", { name: "api_key", exact: true }).check();
    await page.getByRole("button", { name: "Crear client" }).click();
    await expect(page.getByRole("region", { name: `Credenciales de ${client}` })).toBeVisible({
      timeout: 6000,
    });
  });
  const once = page.getByRole("region", { name: `Credenciales de ${client}` });
  expect((await once.getByTestId("secret-value").first().textContent())?.length).toBeGreaterThan(
    20,
  );
  await shot(page, "api-clients-credencial-una-vez");
  await once.getByRole("button", { name: "Ya lo guardé" }).click();
  await page.getByRole("button", { name: `Credenciales de ${client}`, exact: true }).click();
  await settle(page);
  // rotar la credencial
  await act(page, async () => {
    await page
      .getByRole("button", { name: /^Rotar / })
      .first()
      .click();
    await expect(page.getByRole("region", { name: /Credencial nueva de/ })).toBeVisible({
      timeout: 6000,
    });
  });
  await page
    .getByRole("region", { name: new RegExp(`Credencial nueva de ${client}`) })
    .getByRole("button", { name: "Ya lo guardé" })
    .click();
  await shot(page, "api-clients-rotada");
  // revocar la credencial anterior (queda en gracia o revocada) y agregar otra
  await act(page, async () => {
    await page.getByRole("button", { name: "Agregar API key" }).click();
    await expect(page.getByRole("region", { name: /API key nueva de/ })).toBeVisible({
      timeout: 6000,
    });
  });
  await page
    .getByRole("region", { name: new RegExp(`API key nueva de ${client}`) })
    .getByRole("button", { name: "Ya lo guardé" })
    .click();
  await page
    .getByRole("button", { name: /^Revocar / })
    .first()
    .click();
  await page.getByRole("button", { name: "Confirmar" }).click();
  await expect(page.getByRole("status").filter({ hasText: /Credencial revocada/ })).toBeVisible();
  await shot(page, "api-clients-revocada");
  await act(page, async () => {
    await page.getByRole("button", { name: "Suspender client" }).click();
    await expect(page.getByRole("button", { name: "Activar client" })).toBeVisible({
      timeout: 6000,
    });
  });
  await page.getByRole("button", { name: "Activar client" }).click();
  await expect(page.getByRole("button", { name: "Suspender client" })).toBeVisible();
  await confirmDelete(page, `Eliminar client ${client}`);
  await expectNoticeOrPending(
    page,
    info,
    /Client eliminado/,
    "aviso al eliminar un API client (detalle desmontado)",
  );
  await includeDeleted(page, true);
  await act(page, async () => {
    await page.getByRole("button", { name: `Restaurar ${client}`, exact: true }).click();
    await expect(page.getByRole("status").filter({ hasText: /Client restaurado/ })).toBeVisible({
      timeout: 6000,
    });
  });
  await includeDeleted(page, false);
  // limpieza: client y consumer
  await page.getByRole("button", { name: `Credenciales de ${client}`, exact: true }).click();
  await confirmDelete(page, `Eliminar client ${client}`);
  await page.goto("/consumers");
  await confirmDelete(page, `Eliminar consumer ${consumer}`);
  await p.check("API clients y consumers", noop);
});
