// Documentos legales (oleada 19d): lista de versiones con su vigencia y conteos, publicación con el
// cuerpo exacto, acciones según el permiso (personas y CSV tienen permisos propios), borrado con
// restore y screenId. Mismo código de producción con fetch falso.
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ALL_PERMISSIONS, mount, page, type Call, type Reply } from "./test/harness";

const T = "/v1/admin/tenants/t-demo";
const PERMS = [...ALL_PERMISSIONS, "legal:*"];

const doc = (over: Record<string, unknown> = {}): Record<string, unknown> => ({
  id: "d-1",
  type: "terms",
  version: 2,
  required: true,
  effectiveFrom: "2027-01-01T00:00:00Z",
  content: { es: { url: "https://example.com/terminos" } },
  state: "current",
  deletedAt: null,
  createdAt: "2027-01-01T00:00:00Z",
  acceptedCount: 7,
  ...over,
});
const OLD = doc({ id: "d-0", version: 1, state: "superseded", acceptedCount: 12 });
const GONE = doc({ id: "d-9", version: 3, state: "deleted", deletedAt: "2027-02-01T00:00:00Z" });

const lister =
  (...rows: Record<string, unknown>[]) =>
  (c: Call): Reply | undefined =>
    c.method === "GET" && c.path.startsWith(`${T}/legal/documents`) ? page(rows) : undefined;

const saved: { name: string }[] = [];
beforeEach(() => {
  saved.length = 0;
  URL.createObjectURL = vi.fn(() => "blob:test");
  URL.revokeObjectURL = vi.fn();
  vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(function (
    this: HTMLAnchorElement,
  ) {
    saved.push({ name: this.download });
  });
});
afterEach(() => {
  vi.restoreAllMocks();
});

describe("documentos legales", () => {
  it("lista versiones con vigencia, obligatoriedad y conteo agregado; la ruta lleva su screenId", async () => {
    mount("/legal", lister(doc(), OLD), { permissions: PERMS });
    const table = await screen.findByRole("table", { name: "Documentos legales de t-demo" });
    expect(document.querySelector("[data-gd-screen='admin-legal']")).not.toBeNull();
    const row = async (state: string): Promise<HTMLElement> => {
      const cell = await within(table).findByText(state);
      const tr = cell.closest("tr");
      if (tr === null) throw new Error("sin fila");
      return tr;
    };
    const current = await row("Vigente");
    expect(within(current).getByText("7")).toBeInTheDocument();
    expect(within(current).getByText("Sí (bloquea el login)")).toBeInTheDocument();
    const old = await row("Reemplazada");
    expect(within(old).getByText("12")).toBeInTheDocument();
  });

  it("publica una versión: cuerpo exacto (solo idiomas cargados, vigencia vacía se omite)", async () => {
    const user = userEvent.setup();
    const { calls } = mount(
      "/legal",
      (c) => (c.method === "GET" ? page([]) : { status: 201, body: doc() }),
      { permissions: PERMS },
    );
    await screen.findByRole("heading", { name: "Publicar una versión nueva", level: 2 });
    await user.selectOptions(screen.getByLabelText("Documento"), "privacy");
    await user.click(screen.getByRole("checkbox", { name: /Obligatorio/ })); // desmarca: informativo
    await user.type(
      screen.getByLabelText("Enlace al documento (ES)"),
      "https://example.com/privacidad",
    );
    await user.type(screen.getByLabelText("Texto corto (EN, opcional)"), "We keep little data.");
    await user.click(screen.getByRole("button", { name: "Publicar versión" }));
    await waitFor(() => {
      expect(calls.some((c) => c.method === "POST")).toBe(true);
    });
    const post = calls.find((c) => c.method === "POST");
    expect(post?.path).toBe(`${T}/legal/documents`);
    expect(post?.body).toEqual({
      type: "privacy",
      required: false,
      content: {
        es: { url: "https://example.com/privacidad" },
        en: { text: "We keep little data." },
      },
    });
  });

  it("las acciones dependen del permiso: sin legal:users ni legal:export no hay personas ni CSV", async () => {
    mount("/legal", lister(doc()), { permissions: ["legal:read"] });
    await screen.findByRole("table", { name: "Documentos legales de t-demo" });
    expect(screen.queryByRole("button", { name: /Ver quién aceptó/ })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Exportar CSV/ })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Publicar versión" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Borrar la versión/ })).not.toBeInTheDocument();
  });

  it("con legal:users muestra las personas de una versión", async () => {
    const user = userEvent.setup();
    const { calls } = mount(
      "/legal",
      (c) => {
        if (c.path.startsWith(`${T}/legal/documents/d-1/acceptances`)) {
          return page([
            {
              userId: "u-1",
              email: "ana@example.com",
              acceptedAt: "2027-01-02T03:04:05Z",
              via: "login",
            },
            {
              userId: "u-2",
              email: "bea@example.com",
              acceptedAt: "2027-01-03T03:04:05Z",
              via: "register",
            },
          ]);
        }
        return lister(doc())(c);
      },
      { permissions: ["legal:read", "legal:users"] },
    );
    await user.click(await screen.findByRole("button", { name: "Ver quién aceptó la versión 2" }));
    const table = await screen.findByRole("table", { name: "Aceptaciones de la versión 2" });
    expect(within(table).getByText("ana@example.com")).toBeInTheDocument();
    expect(within(table).getByText("Alta de cuenta")).toBeInTheDocument();
    expect(calls.some((c) => c.path.startsWith(`${T}/legal/documents/d-1/acceptances`))).toBe(true);
  });

  it("con legal:export descarga el CSV del servidor", async () => {
    const user = userEvent.setup();
    const { calls } = mount(
      "/legal",
      (c) =>
        c.path === `${T}/legal/documents/d-1/acceptances/export`
          ? { status: 200, body: "csv" }
          : lister(doc())(c),
      { permissions: ["legal:read", "legal:export"] },
    );
    await user.click(await screen.findByRole("button", { name: "Exportar CSV de la versión 2" }));
    await waitFor(() => {
      expect(saved).toEqual([{ name: "legal-terms-v2-acceptances.csv" }]);
    });
    expect(calls.some((c) => c.path === `${T}/legal/documents/d-1/acceptances/export`)).toBe(true);
    expect(await screen.findByRole("status")).toHaveTextContent("quedó auditada");
  });

  it("borra con confirmación y restaura una versión borrada", async () => {
    const user = userEvent.setup();
    const { calls } = mount(
      "/legal?includeDeleted=1",
      (c) => {
        if (c.method === "GET") return lister(doc(), GONE)(c);
        return c.method === "DELETE" ? { status: 204 } : { status: 200, body: doc({ id: "d-9" }) };
      },
      { permissions: PERMS },
    );
    await user.click(await screen.findByRole("button", { name: /Borrar la versión 2/ }));
    await user.click(await screen.findByRole("button", { name: /Confirmar|Sí/ }));
    await waitFor(() => {
      expect(
        calls.some((c) => c.method === "DELETE" && c.path === `${T}/legal/documents/d-1`),
      ).toBe(true);
    });
    await user.click(await screen.findByRole("button", { name: "Restaurar la versión 3" }));
    await waitFor(() => {
      expect(calls.some((c) => c.path === `${T}/legal/documents/d-9/restore`)).toBe(true);
    });
  });
});
