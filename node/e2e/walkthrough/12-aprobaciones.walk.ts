// Aprobaciones maker-checker con DOS administradores: qa.admin pide asignar un rol privilegiado,
// no puede aprobar su propia solicitud y qa.admin2 la aprueba (o la rechaza). Al final restablece la
// política del tenant. Crea al segundo admin de QA si hace falta (support/qa-admin2.mjs).
import { type BrowserContext, type Page } from "@playwright/test";
import { expect, test } from "./support/fixtures";
import { act, loginAdmin } from "./support/admin";
import { confirmDelete } from "./support/admin-ui";
import { QA_ADMIN2, RUN_ID, shot, type Probe } from "./support/helpers";

const noop = { allowHttp: [/^4\d\d /] };
const ROLE = `walk-priv-${RUN_ID}`;
const EMAIL = `walk.apr.${RUN_ID}@example.com`;
const APPROVE = /^Aprobar (Asignar rol|role\.assign)$/;
const REJECT = /^Rechazar (Asignar rol|role\.assign)$/;

let ctxA: BrowserContext;
let a: Page;
let pa: Probe;
let ctxB: BrowserContext;
let b: Page;
let pb: Probe;

test.beforeAll(async ({ browser }) => {
  ({ context: ctxA, page: a, p: pa } = await loginAdmin(browser));
  ({ context: ctxB, page: b, p: pb } = await loginAdmin(browser, undefined, QA_ADMIN2));
});
test.afterAll(async () => {
  await ctxA.close();
  await ctxB.close();
});

async function requestAssignment(): Promise<void> {
  await a.goto("/users");
  await a.getByRole("button", { name: `Gestionar ${EMAIL}` }).click();
  await act(a, async () => {
    await a.getByRole("combobox", { name: "Rol", exact: true }).selectOption({ label: ROLE });
    await a.getByRole("button", { name: "Asignar rol" }).click();
    await expect(a.getByRole("status").filter({ hasText: /pendiente de aprobación/ })).toBeVisible({
      timeout: 6000,
    });
  });
}

test("preparación: política con doble control para asignar roles, rol privilegiado y usuario", async () => {
  await a.goto("/approvals");
  await expect(a.getByRole("heading", { name: "Política de doble control" })).toBeVisible();
  await a.getByRole("checkbox", { name: "Doble control activo" }).check();
  await a.getByRole("checkbox", { name: /^(Asignar rol|role\.assign)$/ }).check();
  await act(a, async () => {
    await a.getByRole("button", { name: "Guardar política" }).click();
    await expect(a.getByRole("status").filter({ hasText: /Política guardada/ })).toBeVisible({
      timeout: 6000,
    });
  });
  await shot(a, "aprobaciones-politica-activa");
  await a.goto("/roles");
  await act(a, async () => {
    await a.getByLabel("Nombre del rol").fill(ROLE);
    await a.getByRole("checkbox", { name: /^Privilegiado/ }).check();
    await a.getByRole("button", { name: "Crear rol" }).click();
    await expect(a.getByRole("button", { name: `Permisos de ${ROLE}` })).toBeVisible({
      timeout: 6000,
    });
  });
  await a.goto("/users");
  await act(a, async () => {
    await a.getByLabel("Correo electrónico", { exact: true }).fill(EMAIL);
    await a.getByRole("button", { name: "Crear usuario" }).click();
    await expect(a.getByRole("button", { name: `Gestionar ${EMAIL}` })).toBeVisible({
      timeout: 6000,
    });
  });
});

test("solicitar la asignación: queda pendiente y quien la pidió no puede aprobarla", async () => {
  await requestAssignment();
  await shot(a, "aprobaciones-pendiente-solicitada");
  await a.goto("/approvals");
  await expect(a.getByRole("button", { name: APPROVE }).first()).toBeVisible();
  await a.getByRole("button", { name: APPROVE }).first().click();
  await expect(a.getByRole("alert")).toBeVisible();
  await shot(a, "aprobaciones-autoaprobacion-rechazada");
  await pa.check("aprobaciones: autoaprobación", noop);
});

test("el segundo administrador aprueba la solicitud", async () => {
  await b.goto("/approvals");
  await expect(b.getByRole("button", { name: APPROVE }).first()).toBeVisible();
  await shot(b, "aprobaciones-admin2-ve-pendiente");
  await act(
    b,
    async () => {
      await b.getByRole("button", { name: APPROVE }).first().click();
      await expect(b.getByRole("status").filter({ hasText: /Solicitud aprobada/ })).toBeVisible({
        timeout: 6000,
      });
    },
    QA_ADMIN2,
  );
  await shot(b, "aprobaciones-aprobada");
  await expect(b.getByRole("cell", { name: "approved" }).first()).toBeVisible();
  await pb.check("aprobaciones: aprobar", noop);
});

test("otra solicitud: el segundo administrador la rechaza", async () => {
  await a.goto("/users");
  await a.getByRole("button", { name: `Gestionar ${EMAIL}` }).click();
  await act(a, async () => {
    await a.getByRole("combobox", { name: "Rol", exact: true }).selectOption({ label: ROLE });
    await a.getByRole("button", { name: "Quitar rol" }).click();
    await expect(a.getByRole("status").filter({ hasText: /Rol quitado/ })).toBeVisible({
      timeout: 6000,
    });
  });
  await requestAssignment();
  await b.goto("/approvals");
  await act(
    b,
    async () => {
      await b.getByRole("button", { name: REJECT }).first().click();
      await expect(b.getByRole("status").filter({ hasText: /Solicitud rechazada/ })).toBeVisible({
        timeout: 6000,
      });
    },
    QA_ADMIN2,
  );
  await shot(b, "aprobaciones-rechazada");
  await expect(b.getByRole("cell", { name: "rejected" }).first()).toBeVisible();
  await pb.check("aprobaciones: rechazar", noop);
});

test("limpieza: política restablecida, usuario y rol eliminados", async () => {
  await a.goto("/approvals");
  await act(a, async () => {
    await a.getByRole("button", { name: "Usar valores por defecto" }).click();
    await expect(a.getByRole("status").filter({ hasText: /restablecida/ })).toBeVisible({
      timeout: 6000,
    });
  });
  await a.goto("/users");
  await a.getByRole("button", { name: `Gestionar ${EMAIL}` }).click();
  await confirmDelete(a, "Eliminar usuario");
  await a.goto("/roles");
  await confirmDelete(a, `Eliminar ${ROLE}`);
  await pa.check("aprobaciones: limpieza", noop);
});
