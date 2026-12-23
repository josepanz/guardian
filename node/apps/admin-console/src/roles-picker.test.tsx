// Selector de permisos del rol: casillas del catálogo (con comodines) en vez de escribir las claves,
// filtro, respaldo en texto si el catálogo no carga y mensaje claro ante un permiso inexistente (422).
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import { ALL_PERMISSIONS, mount, page } from "./test/harness";

const CATALOG = [
  { id: "p1", key: "users:*", description: "Todo sobre usuarios", status: "active" },
  { id: "p2", key: "users:read", description: null, status: "active" },
  { id: "p3", key: "roles:*", description: null, status: "active" },
  { id: "p4", key: "audit:read", description: "Leer la auditoría", status: "active" },
];
const soporte = {
  id: "r1",
  name: "soporte",
  description: null,
  system: false,
  privileged: false,
  permissions: ["users:read", "viejo:read"],
  status: "active",
};
const PERMS = [...ALL_PERMISSIONS, "permissions:read"];

describe("selector de permisos del rol", () => {
  it("alta: se elige del catálogo (agrupado, con comodines explicados) y se envía solo lo tildado", async () => {
    const user = userEvent.setup();
    const { calls } = mount(
      "/roles",
      (c) => {
        if (c.path.startsWith("/v1/admin/permissions")) return page(CATALOG);
        if (c.method === "POST") return { status: 201, body: soporte };
        return c.method === "GET" ? page([]) : undefined;
      },
      { permissions: PERMS },
    );
    const picker = await screen.findByRole("group", { name: "Permisos iniciales" });
    expect(within(picker).getByRole("group", { name: "users" })).toBeInTheDocument();
    expect(
      within(picker).getByRole("checkbox", {
        name: "users:* — todas las acciones · Todo sobre usuarios",
      }),
    ).toBeInTheDocument();
    expect(within(picker).getByText("0 seleccionados")).toBeInTheDocument();
    await user.click(within(picker).getByRole("checkbox", { name: "users:read" }));
    await user.click(within(picker).getByRole("checkbox", { name: /^audit:read/ }));
    expect(within(picker).getByText("2 seleccionados")).toBeInTheDocument();
    await user.type(screen.getByLabelText("Nombre del rol"), "lector");
    await user.click(screen.getByRole("button", { name: "Crear rol" }));
    await waitFor(() => {
      expect(calls.find((c) => c.method === "POST")?.body).toMatchObject({
        name: "lector",
        permissions: ["audit:read", "users:read"],
      });
    });
  });

  it("filtra por clave o descripción sin perder lo ya tildado", async () => {
    const user = userEvent.setup();
    const { calls } = mount(
      "/roles",
      (c) => {
        if (c.path.startsWith("/v1/admin/permissions")) return page(CATALOG);
        if (c.method === "POST") return { status: 201, body: soporte };
        return c.method === "GET" ? page([]) : undefined;
      },
      { permissions: PERMS },
    );
    const picker = await screen.findByRole("group", { name: "Permisos iniciales" });
    await user.click(within(picker).getByRole("checkbox", { name: "users:read" }));
    await user.type(within(picker).getByLabelText("Filtrar permisos"), "auditoría");
    expect(within(picker).getByRole("checkbox", { name: /^audit:read/ })).toBeVisible();
    expect(
      within(picker).getByRole("checkbox", { name: "users:read", hidden: true }),
    ).not.toBeVisible();
    await user.type(within(picker).getByLabelText("Filtrar permisos"), "zzz");
    expect(within(picker).getByText(/Ningún permiso coincide/)).toBeInTheDocument();
    await user.type(screen.getByLabelText("Nombre del rol"), "x");
    await user.click(screen.getByRole("button", { name: "Crear rol" }));
    await waitFor(() => {
      expect(calls.find((c) => c.method === "POST")?.body).toMatchObject({
        permissions: ["users:read"], // lo oculto por el filtro igual se envía
      });
    });
  });

  it("edición: precarga lo del rol y muestra aparte lo que ya no está en el catálogo", async () => {
    const user = userEvent.setup();
    const { calls } = mount(
      "/roles",
      (c) => {
        if (c.path.startsWith("/v1/admin/permissions")) return page(CATALOG);
        if (c.method === "PUT") return { status: 200, body: soporte };
        return c.method === "GET" ? page([soporte]) : undefined;
      },
      { permissions: PERMS },
    );
    await user.click(await screen.findByRole("button", { name: "Permisos de soporte" }));
    const picker = await screen.findByRole("group", {
      name: "Permisos del catálogo",
    });
    expect(within(picker).getByRole("checkbox", { name: "users:read" })).toBeChecked();
    const outside = within(picker).getByRole("group", { name: "Fuera del catálogo" });
    expect(within(outside).getByRole("checkbox", { name: "viejo:read" })).toBeChecked();
    await user.click(within(outside).getByRole("checkbox", { name: "viejo:read" }));
    await user.click(within(picker).getByRole("checkbox", { name: /^roles:\*/ }));
    await user.click(screen.getByRole("button", { name: "Guardar permisos" }));
    await waitFor(() => {
      expect(calls.find((c) => c.method === "PUT")?.body).toEqual({
        permissions: ["roles:*", "users:read"],
      });
    });
  });

  it("un permiso inexistente (422) se nombra y se explica cómo elegir del catálogo", async () => {
    const user = userEvent.setup();
    mount(
      "/roles",
      (c) => {
        if (c.path.startsWith("/v1/admin/permissions")) return { status: 500 };
        if (c.method === "POST") {
          return {
            status: 422,
            body: {
              code: "ROLE_PERMISSION_INVALID",
              reasons: ["permission.unknown:users:leer", "permission.unknown:otro:*"],
            },
          };
        }
        return c.method === "GET" ? page([]) : undefined;
      },
      { permissions: PERMS },
    );
    await user.type(await screen.findByLabelText("Nombre del rol"), "x");
    await user.type(screen.getByLabelText("Permisos iniciales"), "users:leer otro:*");
    await user.click(screen.getByRole("button", { name: "Crear rol" }));
    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent("el permiso «users:leer» no existe en el catálogo");
    expect(alert).toHaveTextContent("el permiso «otro:*» no existe en el catálogo");
    expect(alert).toHaveTextContent("un comodín como users:* cubre todas las acciones");
  });

  it("sin el catálogo (error o sin permissions:read) vuelve al cuadro de texto con aviso", async () => {
    const { calls } = mount("/roles", (c) => (c.method === "GET" ? page([]) : undefined));
    expect(await screen.findByLabelText("Permisos iniciales")).toHaveAttribute(
      "name",
      "permissions",
    );
    // ALL_PERMISSIONS no trae permissions:read: ni siquiera se pide el catálogo
    expect(calls.some((c) => c.path.startsWith("/v1/admin/permissions"))).toBe(false);
    expect(screen.getByText(/No se pudo cargar el catálogo de permisos/)).toBeInTheDocument();
  });
});
