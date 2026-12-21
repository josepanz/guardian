// Recursos (APIs) del integrador (oleada 18b): alta con catálogo, detalle con asignación a roles,
// ciclo de vida, allowlist en el cliente OAuth y screenId. Mismo código de producción con fetch falso.
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import { parsePermissionLines } from "./pages/resource-draft";
import { ALL_PERMISSIONS, mount, page, type Call, type Reply } from "./test/harness";

const T = "/v1/admin/tenants/t-demo";
const PERMS = [...ALL_PERMISSIONS, "resources:*"];

const res = (over: Record<string, unknown> = {}): Record<string, unknown> => ({
  id: "r-1",
  identifier: "https://api.example.com",
  name: "Orders API",
  description: null,
  status: "active",
  deletedAt: null,
  createdAt: "2026-01-01T00:00:00Z",
  permissionsCount: 2,
  ...over,
});
const detail = res({
  permissions: [
    { id: "p-1", key: "orders:read", description: { es: "Leer pedidos", en: "Read orders" } },
    { id: "p-2", key: "orders:write", description: null },
  ],
});

describe("parsePermissionLines", () => {
  it("clave sola o con descripciones es|en|pt; sin repetidas ni vacías", () => {
    expect(
      parsePermissionLines("orders:read | Leer | Read | Ler\n\norders:write\norders:read"),
    ).toEqual([
      { key: "orders:read", description: { es: "Leer", en: "Read", pt: "Ler" } },
      { key: "orders:write" },
    ]);
  });
});

describe("recursos (APIs)", () => {
  it("crea un recurso con su catálogo: cuerpo exacto", async () => {
    const user = userEvent.setup();
    const { calls } = mount(
      "/resources",
      (c) => (c.method === "GET" ? page([]) : { status: 201, body: detail }),
      { permissions: PERMS },
    );
    await user.type(
      await screen.findByRole("textbox", { name: "Identificador del recurso" }),
      "orders-api",
    );
    await user.type(screen.getByLabelText("Nombre"), "Orders API");
    await user.type(
      screen.getByLabelText("Permisos del catálogo (uno por línea)"),
      "orders:read | Leer pedidos{enter}orders:write",
    );
    await user.click(screen.getByRole("button", { name: "Crear recurso" }));
    await waitFor(() => {
      expect(calls.find((c) => c.method === "POST")?.path).toBe(`${T}/resources`);
    });
    expect(calls.find((c) => c.method === "POST")?.body).toEqual({
      identifier: "orders-api",
      name: "Orders API",
      permissions: [
        { key: "orders:read", description: { es: "Leer pedidos" } },
        { key: "orders:write" },
      ],
    });
  });

  it("detalle: catálogo y asignación de permisos a un rol (PUT con las claves marcadas)", async () => {
    const user = userEvent.setup();
    const handler = (c: Call): Reply | undefined => {
      if (c.path === `${T}/resources/r-1/grants`) {
        return {
          status: 200,
          body: [{ roleId: "ro-1", roleName: "clerk", permissions: ["orders:read"] }],
        };
      }
      if (c.path === `${T}/resources/r-1` && c.method === "GET")
        return { status: 200, body: detail };
      if (c.path.startsWith(`${T}/roles`)) {
        return page([
          {
            id: "ro-1",
            name: "clerk",
            description: null,
            system: false,
            privileged: false,
            permissions: [],
            status: "active",
            deletedAt: null,
          },
        ]);
      }
      if (c.path.startsWith(`${T}/resources`) && c.method === "GET") return page([res()]);
      if (c.method === "PUT") {
        return {
          status: 200,
          body: { roleId: "ro-1", roleName: "clerk", permissions: ["orders:write"] },
        };
      }
      return undefined;
    };
    const { calls } = mount("/resources", handler, { permissions: PERMS });
    await user.click(
      await screen.findByRole("button", { name: "Administrar https://api.example.com" }),
    );
    const catalog = await screen.findByRole("table", {
      name: "Permisos del recurso https://api.example.com",
    });
    expect(within(catalog).getByText("orders:read")).toBeInTheDocument();
    expect(within(catalog).getByText("Leer pedidos")).toBeInTheDocument();
    expect((await screen.findAllByText("clerk")).length).toBeGreaterThan(0);
    await user.selectOptions(await screen.findByLabelText("Rol"), "ro-1");
    const read = screen.getByRole("checkbox", { name: "orders:read" });
    expect(read).toBeChecked();
    await user.click(read);
    await user.click(screen.getByRole("checkbox", { name: "orders:write" }));
    await user.click(screen.getByRole("button", { name: "Guardar asignación" }));
    await waitFor(() => {
      expect(calls.find((c) => c.method === "PUT")?.path).toBe(
        `${T}/resources/r-1/roles/ro-1/permissions`,
      );
    });
    expect(calls.find((c) => c.method === "PUT")?.body).toEqual({ permissions: ["orders:write"] });
  });

  it("ciclo de vida: restaurar un recurso borrado y deshabilitar uno activo", async () => {
    const user = userEvent.setup();
    const { calls } = mount(
      "/resources",
      (c) => {
        if (c.method === "GET") {
          return page([
            res({ id: "r-1" }),
            res({
              id: "r-2",
              identifier: "old-api",
              status: "deleted",
              deletedAt: "2026-02-01T00:00:00Z",
            }),
          ]);
        }
        return { status: 200, body: res() };
      },
      { permissions: PERMS },
    );
    await user.click(await screen.findByRole("button", { name: /Restaurar old-api/ }));
    await waitFor(() => {
      expect(calls.some((c) => c.path === `${T}/resources/r-2/restore`)).toBe(true);
    });
    await user.click(screen.getByRole("button", { name: /Inactivar https:\/\/api.example.com/ }));
    await waitFor(() => {
      expect(calls.some((c) => c.method === "PATCH" && c.path === `${T}/resources/r-1`)).toBe(true);
    });
    expect(calls.find((c) => c.method === "PATCH")?.body).toEqual({ status: "disabled" });
  });

  it("sin permiso de creación no hay formulario; la ruta lleva su screenId", async () => {
    mount("/resources", () => page([]), { permissions: ["resources:read"] });
    await screen.findByRole("heading", { name: "Recursos (APIs)", level: 2 });
    expect(screen.queryByRole("button", { name: "Crear recurso" })).not.toBeInTheDocument();
    expect(document.querySelector("[data-gd-screen='admin-resources']")).not.toBeNull();
  });
});

describe("allowlist de recursos en el cliente OAuth", () => {
  it("las casillas marcadas se suman a las audiencias", async () => {
    const user = userEvent.setup();
    const { calls } = mount(
      "/oauth-clients",
      (c) => {
        if (c.path.startsWith(`${T}/resources`)) return page([res()]);
        if (c.method === "GET") return page([]);
        return {
          status: 201,
          body: {
            id: "c-1",
            clientId: "cl_x",
            name: "x",
            type: "public",
            status: "active",
            deletedAt: null,
            redirectUris: [],
            postLogoutRedirectUris: [],
            allowedOrigins: [],
            grantTypes: [],
            scopes: [],
            audiences: [],
            tokenEndpointAuthMethod: "none",
            secrets: [],
            jwks: [],
          },
        };
      },
      { permissions: PERMS },
    );
    await user.type(await screen.findByLabelText("Nombre del cliente"), "SPA");
    await user.selectOptions(screen.getByLabelText("Tipo de cliente"), "public");
    await user.type(
      screen.getByLabelText("Audiencias (una por línea)"),
      "https://other.example.org",
    );
    await user.click(await screen.findByRole("checkbox", { name: /Orders API/ }));
    await user.click(screen.getByRole("button", { name: "Crear cliente" }));
    await waitFor(() => {
      expect(calls.some((c) => c.method === "POST")).toBe(true);
    });
    expect(
      (calls.find((c) => c.method === "POST")?.body as { audiences: string[] }).audiences,
    ).toEqual(["https://other.example.org", "https://api.example.com"]);
  });
});
