// Asignación de permisos de un recurso a clientes M2M (20e): solo clientes con client_credentials y el
// recurso en su allowlist; PUT con las claves marcadas; lo asignado se precarga.
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import { ALL_PERMISSIONS, mount, page, type Call, type Reply } from "./test/harness";

const T = "/v1/admin/tenants/t-demo";
const PERMS = [...ALL_PERMISSIONS, "resources:*"];
const IDENT = "https://api.example.com";
const detail = {
  id: "r-1",
  identifier: IDENT,
  name: "Orders API",
  description: null,
  status: "active",
  deletedAt: null,
  createdAt: "2026-01-01T00:00:00Z",
  permissionsCount: 2,
  permissions: [
    { id: "p-1", key: "orders:read", description: null },
    { id: "p-2", key: "orders:write", description: null },
  ],
};
const m2m = (id: string, name: string, over: Record<string, unknown> = {}) => ({
  id,
  clientId: `cl_${id}`,
  name,
  type: "confidential",
  applicationType: "web",
  status: "active",
  deletedAt: null,
  redirectUris: [],
  grantTypes: ["client_credentials"],
  tokenEndpointAuthMethod: "client_secret_basic",
  audiences: [IDENT],
  ...over,
});

const handler = (c: Call): Reply | undefined => {
  if (c.path === `${T}/resources/r-1/client-grants`) {
    return {
      status: 200,
      body: [{ clientId: "c-1", clientName: "Facturador", permissions: ["orders:read"] }],
    };
  }
  if (c.path === `${T}/resources/r-1/grants`) return { status: 200, body: [] };
  if (c.path === `${T}/resources/r-1` && c.method === "GET") return { status: 200, body: detail };
  if (c.path.startsWith(`${T}/clients`) && c.method === "GET") {
    return page([
      m2m("c-1", "Facturador"),
      m2m("c-2", "Otro sin recurso", { audiences: ["https://otra.example.org"] }),
      m2m("c-3", "Web", { grantTypes: ["authorization_code"] }),
    ]);
  }
  if (c.path.startsWith(`${T}/roles`)) return page([]);
  if (c.path.startsWith(`${T}/resources`) && c.method === "GET") return page([detail]);
  if (c.method === "PUT") {
    return {
      status: 200,
      body: { clientId: "c-1", clientName: "Facturador", permissions: ["orders:write"] },
    };
  }
  return undefined;
};

describe("asignación a clientes M2M", () => {
  it("ofrece solo clientes elegibles, precarga lo asignado y manda el PUT con lo marcado", async () => {
    const user = userEvent.setup();
    const { calls } = mount("/resources", handler, { permissions: PERMS });
    await user.click(await screen.findByRole("button", { name: `Administrar ${IDENT}` }));
    const title = await screen.findByText("Asignación a clientes M2M");
    const section = title.closest("section");
    if (section === null) throw new Error("sin sección");
    const q = within(section);
    expect(await q.findByText("Facturador", { selector: "strong" })).toBeInTheDocument();
    const select = await q.findByLabelText("Cliente M2M");
    const options = within(select)
      .getAllByRole("option")
      .map((o) => o.textContent);
    expect(options).toEqual(["Elegí un cliente", "Facturador"]);
    await user.selectOptions(select, "c-1");
    expect(q.getByRole("checkbox", { name: "orders:read" })).toBeChecked();
    expect(q.getByRole("checkbox", { name: "orders:write" })).not.toBeChecked();
    await user.click(q.getByRole("checkbox", { name: "orders:read" }));
    await user.click(q.getByRole("checkbox", { name: "orders:write" }));
    await user.click(q.getByRole("button", { name: "Guardar asignación al cliente" }));
    await waitFor(() => {
      const put = calls.find((c) => c.method === "PUT");
      expect(put?.path).toBe(`${T}/resources/r-1/clients/c-1/permissions`);
      expect(put?.body).toEqual({ permissions: ["orders:write"] });
    });
    expect(await screen.findByText("Asignación al cliente guardada.")).toBeInTheDocument();
  });

  it("sin permiso de resources:update solo lista, no ofrece el formulario", async () => {
    const user = userEvent.setup();
    mount("/resources", handler, { permissions: [...ALL_PERMISSIONS, "resources:read"] });
    await user.click(
      await screen
        .findByRole("button", { name: `Ver ${IDENT}` })
        .catch(() => screen.findByRole("button", { name: `Administrar ${IDENT}` })),
    );
    expect(await screen.findByText("Facturador", { selector: "strong" })).toBeInTheDocument();
    expect(screen.queryByLabelText("Cliente M2M")).not.toBeInTheDocument();
  });
});
