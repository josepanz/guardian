// Clientes OAuth de cada tipo creados desde la consola (web confidencial, SPA pública, nativo,
// M2M): alta, secreto de una sola vez, edición (acceso, MFA, atestación), rotación del secreto,
// inactivar/activar, borrar y restaurar.
import { type BrowserContext, type Page } from "@playwright/test";
import { expect, test } from "./support/fixtures";
import { act, loginAdmin } from "./support/admin";
import {
  confirmDelete,
  createOAuthClient,
  includeDeleted,
  type OAuthClientSpec,
} from "./support/admin-ui";
import { RUN_ID, settle, shot, type Probe } from "./support/helpers";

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

const SPECS: Record<string, OAuthClientSpec> = {
  web: {
    name: `walk-web-${RUN_ID}`,
    kind: "confidential",
    app: "web",
    method: "client_secret_basic",
    grants: ["authorization_code", "refresh_token"],
    redirects: ["http://localhost:4000/callback"],
    scopes: "openid profile",
  },
  spa: {
    name: `walk-spa-${RUN_ID}`,
    kind: "public",
    app: "web",
    method: "none",
    grants: ["authorization_code", "refresh_token"],
    redirects: ["http://localhost:4001/callback"],
    origins: ["http://localhost:4001"],
    scopes: "openid profile",
  },
  nativo: {
    name: `walk-nativo-${RUN_ID}`,
    kind: "public",
    app: "native",
    method: "none",
    grants: ["authorization_code", "refresh_token"],
    redirects: ["com.example.walk:/callback"],
    scopes: "openid",
    trusted: true,
  },
  m2m: {
    name: `walk-m2m-${RUN_ID}`,
    kind: "confidential",
    app: "web",
    method: "client_secret_basic",
    grants: ["client_credentials"],
  },
};

for (const [key, spec] of Object.entries(SPECS)) {
  test(`cliente ${key}: crear, ver el secreto una vez, editar acceso y MFA`, async () => {
    const secret = await createOAuthClient(page, spec);
    if (spec.kind === "confidential") expect(secret?.length ?? 0).toBeGreaterThan(20);
    else expect(secret).toBeUndefined();
    await expect(page.getByRole("row", { name: new RegExp(spec.name) })).toBeVisible();
    await shot(page, `oauth-${key}-creado`);
    await page.getByRole("button", { name: `Credenciales de ${spec.name}`, exact: true }).click();
    await settle(page);
    // Edición: MFA del cliente y acceso (recursos).
    await expect(page.getByRole("heading", { name: `MFA de ${spec.name}` })).toBeVisible();
    await act(page, async () => {
      await page
        .getByRole("region", { name: `MFA de ${spec.name}` })
        .getByLabel("MFA de este cliente", { exact: true })
        .selectOption("optional");
      await page.getByRole("button", { name: "Guardar MFA" }).click();
      await expect(
        page.getByRole("status").filter({ hasText: /MFA del cliente guardada/ }),
      ).toBeVisible({
        timeout: 6000,
      });
    });
    await expect(
      page.getByRole("heading", { name: new RegExp(`^Acceso de ${spec.name}`) }),
    ).toBeVisible();
    await act(page, async () => {
      await page.getByRole("button", { name: "Guardar acceso" }).click();
      await expect(
        page.getByRole("status").filter({ hasText: /Acceso del cliente guardado/ }),
      ).toBeVisible({
        timeout: 6000,
      });
    });
    if (key === "nativo") {
      await expect(
        page.getByRole("heading", { name: `Atestación de app de ${spec.name}` }),
      ).toBeVisible();
      await act(page, async () => {
        await page.getByRole("combobox", { name: "Modo de atestación" }).selectOption("shadow");
        await page.getByLabel("Package name de la app Android").fill("com.example.walk");
        await page
          .getByLabel("Huellas SHA-256 del certificado de firma (una por línea)")
          .fill("AA:".repeat(31) + "AA");
        await page.getByRole("button", { name: "Guardar atestación" }).click();
        await expect(
          page.getByRole("status").filter({ hasText: /Atestación de app guardada/ }),
        ).toBeVisible({
          timeout: 6000,
        });
      });
    }
    if (key === "m2m") {
      await expect(
        page.getByRole("heading", { name: `Permisos asignados a ${spec.name}` }),
      ).toBeVisible();
    }
    await shot(page, `oauth-${key}-editado`);
    await p.check(`oauth ${key}`, noop);
  });
}

test("rotar el secreto de un cliente confidencial (con gracia) y ver la generación nueva", async () => {
  const name = SPECS.web?.name ?? "";
  await page.goto("/oauth-clients");
  await page.getByRole("button", { name: `Credenciales de ${name}`, exact: true }).click();
  await expect(page.getByRole("heading", { name: `Credenciales de ${name}` })).toBeVisible();
  await page.getByLabel(/^Gracia/).fill("60");
  await act(page, async () => {
    await page.getByRole("button", { name: "Rotar secreto" }).click();
    await expect(page.getByRole("region", { name: "Secreto nuevo" })).toBeVisible({
      timeout: 6000,
    });
  });
  const fresh = await page
    .getByRole("region", { name: "Secreto nuevo" })
    .getByTestId("secret-value")
    .textContent();
  expect(fresh?.length ?? 0).toBeGreaterThan(20);
  await page
    .getByRole("region", { name: "Secreto nuevo" })
    .getByRole("button", { name: "Ya lo guardé" })
    .click();
  await expect(page.getByRole("table", { name: "Secretos" }).getByRole("row")).toHaveCount(3); // encabezado + 2 generaciones
  await shot(page, "oauth-web-secreto-rotado");
  await p.check("oauth: rotar secreto", noop);
});

test("inactivar y activar; borrar y restaurar cada cliente (vuelve suspendido)", async () => {
  await page.goto("/oauth-clients");
  for (const spec of Object.values(SPECS)) {
    await page.getByRole("button", { name: `Inactivar ${spec.name}`, exact: true }).click();
    await expect(
      page.getByRole("button", { name: `Activar ${spec.name}`, exact: true }),
    ).toBeVisible();
    await page.getByRole("button", { name: `Activar ${spec.name}`, exact: true }).click();
    await expect(
      page.getByRole("button", { name: `Inactivar ${spec.name}`, exact: true }),
    ).toBeVisible();
    await confirmDelete(page, `Eliminar cliente ${spec.name}`);
    await expect(page.getByRole("status").filter({ hasText: /Cliente eliminado/ })).toBeVisible();
  }
  await includeDeleted(page, true);
  await shot(page, "oauth-eliminados-visibles");
  for (const spec of Object.values(SPECS)) {
    await act(page, async () => {
      await page.getByRole("button", { name: `Restaurar ${spec.name}`, exact: true }).click();
      await expect(page.getByRole("status").filter({ hasText: /Cliente restaurado/ })).toBeVisible({
        timeout: 6000,
      });
    });
  }
  await includeDeleted(page, false);
  for (const spec of Object.values(SPECS)) {
    await expect(page.getByRole("row", { name: new RegExp(spec.name) })).toContainText(/suspended/);
  }
  await shot(page, "oauth-restaurados-suspendidos");
  // limpieza: eliminarlos de nuevo
  for (const spec of Object.values(SPECS))
    await confirmDelete(page, `Eliminar cliente ${spec.name}`);
  await p.check("oauth: ciclo de vida", noop);
});
