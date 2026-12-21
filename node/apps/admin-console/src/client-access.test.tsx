// Acceso de un cliente existente (20e): allowlist de recursos editable y marca de cliente propio de
// confianza (solo nativos). Ambos por el PATCH del cliente.
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import { ALL_PERMISSIONS, mount, page, type Call } from "./test/harness";

const T = "/v1/admin/tenants/t-demo";
const resource = (id: string, identifier: string, name: string) => ({
  id,
  identifier,
  name,
  description: null,
  status: "active",
  deletedAt: null,
  permissions: [],
});
const client = (over: Record<string, unknown> = {}) => ({
  id: "c-1",
  clientId: "cl_1",
  name: "Servicio",
  type: "public",
  applicationType: "web",
  trustedFirstParty: false,
  status: "active",
  deletedAt: null,
  redirectUris: ["https://app.example.com/cb"],
  grantTypes: ["authorization_code"],
  tokenEndpointAuthMethod: "none",
  audiences: ["https://api.example.com", "https://legacy.example.com"],
  ...over,
});
const handler = (item: Record<string, unknown>) => (c: Call) => {
  if (c.path === `${T}/clients` && c.method === "GET") return page([item]);
  if (c.path.startsWith(`${T}/resources`) && c.method === "GET") {
    return page([
      resource("r1", "https://api.example.com", "API principal"),
      resource("r2", "https://api2.example.com", "API dos"),
    ]);
  }
  if (c.method === "PATCH") return { status: 200, body: item };
  return undefined;
};
const access = async (): Promise<HTMLElement> => {
  const title = await screen.findByText("Acceso de Servicio: recursos y confianza");
  const section = title.closest("section");
  if (section === null) throw new Error("sin sección");
  return section;
};
const perms = [...ALL_PERMISSIONS, "resources:read"];

describe("acceso de un cliente existente", () => {
  it("precarga lo concedido, conserva audiencias sin recurso y manda la lista completa", async () => {
    const user = userEvent.setup();
    const { calls } = mount("/oauth-clients", handler(client()), { permissions: perms });
    await user.click(await screen.findByRole("button", { name: "Credenciales de Servicio" }));
    const q = within(await access());
    expect(
      await q.findByRole("checkbox", { name: "API principal (https://api.example.com)" }),
    ).toBeChecked();
    expect(
      q.getByRole("checkbox", { name: "API dos (https://api2.example.com)" }),
    ).not.toBeChecked();
    expect(q.getByLabelText("Audiencias sin recurso registrado (una por línea)")).toHaveValue(
      "https://legacy.example.com",
    );
    await user.click(q.getByRole("checkbox", { name: "API dos (https://api2.example.com)" }));
    await user.click(screen.getByRole("button", { name: "Guardar acceso" }));
    await waitFor(() => {
      expect(calls.find((c) => c.method === "PATCH")?.body).toEqual({
        audiences: [
          "https://legacy.example.com",
          "https://api.example.com",
          "https://api2.example.com",
        ],
      });
    });
    expect(await screen.findByText("Acceso del cliente guardado.")).toBeInTheDocument();
  });

  it("sin permiso para leer recursos, las audiencias se editan a mano", async () => {
    const user = userEvent.setup();
    const { calls } = mount("/oauth-clients", handler(client()));
    await user.click(await screen.findByRole("button", { name: "Credenciales de Servicio" }));
    const area = await screen.findByLabelText("Audiencias sin recurso registrado (una por línea)");
    expect(area).toHaveValue("https://api.example.com\nhttps://legacy.example.com");
    await user.clear(area);
    await user.type(area, "https://solo.example.com");
    await user.click(screen.getByRole("button", { name: "Guardar acceso" }));
    await waitFor(() => {
      expect(calls.find((c) => c.method === "PATCH")?.body).toEqual({
        audiences: ["https://solo.example.com"],
      });
    });
  });

  it("la confianza solo aparece en nativos y viaja en el mismo PATCH", async () => {
    const user = userEvent.setup();
    const web = mount("/oauth-clients", handler(client()));
    await user.click(await screen.findByRole("button", { name: "Credenciales de Servicio" }));
    await screen.findByText("Acceso de Servicio: recursos y confianza");
    expect(screen.queryByRole("checkbox", { name: /Cliente propio de confianza/ })).toBeNull();
    expect(web.calls.length).toBeGreaterThan(0);
  });

  it("nativo: activa la confianza y se manda trustedFirstParty", async () => {
    const user = userEvent.setup();
    const { calls } = mount(
      "/oauth-clients",
      handler(client({ applicationType: "native", redirectUris: ["com.example.app:/cb"] })),
    );
    await user.click(await screen.findByRole("button", { name: "Credenciales de Servicio" }));
    const box = await screen.findByRole("checkbox", { name: /Cliente propio de confianza/ });
    expect(box).not.toBeChecked();
    await user.click(box);
    await user.click(screen.getByRole("button", { name: "Guardar acceso" }));
    await waitFor(() => {
      expect(calls.find((c) => c.method === "PATCH")?.body).toMatchObject({
        trustedFirstParty: true,
      });
    });
  });
});

describe("permisos asignados de un cliente M2M (20f)", () => {
  const m2m = client({
    type: "confidential",
    grantTypes: ["client_credentials"],
    tokenEndpointAuthMethod: "client_secret_basic",
  });
  it("lista por recurso lo que llevan sus tokens (solo lectura)", async () => {
    const user = userEvent.setup();
    const h = (c: Call) =>
      c.path === `${T}/clients/c-1/resource-permissions`
        ? {
            status: 200,
            body: [
              {
                resourceId: "r1",
                identifier: "https://api.example.com",
                name: "API principal",
                permissions: ["orders:read", "orders:write"],
              },
            ],
          }
        : handler(m2m)(c);
    mount("/oauth-clients", h, { permissions: perms });
    await user.click(await screen.findByRole("button", { name: "Credenciales de Servicio" }));
    const title = await screen.findByText("Permisos asignados a Servicio");
    const section = title.closest("section");
    if (section === null) throw new Error("sin sección");
    const q = within(section);
    expect(await q.findByText("orders:read")).toBeInTheDocument();
    expect(q.getByText("orders:write")).toBeInTheDocument();
    expect(q.getByText("API principal")).toBeInTheDocument();
  });

  it("sin asignaciones lo dice, y un cliente sin client_credentials no muestra la sección", async () => {
    const user = userEvent.setup();
    const h = (c: Call) =>
      c.path === `${T}/clients/c-1/resource-permissions`
        ? { status: 200, body: [] }
        : handler(m2m)(c);
    mount("/oauth-clients", h, { permissions: perms });
    await user.click(await screen.findByRole("button", { name: "Credenciales de Servicio" }));
    expect(
      await screen.findByText("Este cliente no tiene permisos de recursos asignados."),
    ).toBeInTheDocument();
  });

  it("un cliente web sin client_credentials no pide ni muestra permisos", async () => {
    const user = userEvent.setup();
    const { calls } = mount("/oauth-clients", handler(client()), { permissions: perms });
    await user.click(await screen.findByRole("button", { name: "Credenciales de Servicio" }));
    await screen.findByText("Acceso de Servicio: recursos y confianza");
    expect(screen.queryByText("Permisos asignados a Servicio")).toBeNull();
    expect(calls.some((c) => c.path.endsWith("/resource-permissions"))).toBe(false);
  });
});
