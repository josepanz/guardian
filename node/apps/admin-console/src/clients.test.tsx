// Clients y credenciales: el secreto se muestra UNA sola vez y la rotación entrega uno nuevo.
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { mount, page, type Handler } from "./test/harness";

const T = "/v1/admin/tenants/t-demo";
const CLIENT = {
  id: "c-1",
  clientId: "demo-client",
  name: "Mi integrador",
  consumerId: "cons-1",
  profile: null,
  allowedAuthModes: ["api_key", "basic"],
  scopes: ["reports:read"],
  allowedIps: [],
  rateLimitPerMinute: 60,
  burst: 10,
  expiresAt: null,
  status: "active",
  statusReason: null,
  lastUsedAt: null,
};

beforeEach(() => {
  Object.defineProperty(navigator, "clipboard", {
    value: { writeText: vi.fn(() => Promise.resolve()) },
    configurable: true,
  });
});

const server =
  (extra: Handler = () => undefined): Handler =>
  (c) => {
    const custom = extra(c);
    if (custom !== undefined) return custom;
    if (c.method === "GET" && c.path.startsWith(`${T}/api-clients/c-1/credentials`)) {
      return {
        status: 200,
        body: [
          {
            id: "gdn_live_abc",
            type: "api_key",
            generation: 1,
            hint: "wxyz",
            status: "active",
            graceUntil: null,
            expiresAt: null,
          },
          {
            id: "secret-g1",
            type: "secret",
            generation: 1,
            hint: "1234",
            status: "active",
            graceUntil: null,
            expiresAt: null,
          },
        ],
      };
    }
    if (c.method === "GET" && c.path.startsWith(`${T}/api-clients`)) return page([CLIENT]);
    if (c.method === "GET" && c.path.startsWith(`${T}/consumers`)) {
      return page([{ id: "cons-1", name: "mi-consumer", description: null, status: "active" }]);
    }
    if (c.method === "GET" && c.path.startsWith(`${T}/client-profiles`)) {
      return page([{ id: "p-1", name: "integrator" }]);
    }
    return undefined;
  };

describe("clients y credenciales", () => {
  it("crea un client y muestra el secreto UNA vez: al descartarlo no hay forma de verlo", async () => {
    const user = userEvent.setup();
    const writeText = vi.spyOn(navigator.clipboard, "writeText");
    const { calls } = mount(
      "/clients",
      server((c) => {
        if (c.method === "POST" && c.path === `${T}/api-clients`) {
          return {
            status: 201,
            body: {
              client: CLIENT,
              credentials: {
                secret: { secret: "gcs1_SECRETO-DE-PRUEBA", generation: 1, hint: "BA" },
                apiKey: { key: "gdn_live_KID_SECRETO_CHK", kid: "KID", hint: "CHK", generation: 1 },
              },
            },
          };
        }
        return undefined;
      }),
    );
    await user.type(await screen.findByLabelText("Nombre del client"), "Mi integrador");
    await user.selectOptions(screen.getByLabelText("Consumer"), "cons-1");
    await user.click(screen.getByLabelText("basic"));
    await user.type(
      screen.getByRole("textbox", { name: /^Scopes/ }),
      "reports:read, reports:write",
    );
    await user.click(screen.getByRole("button", { name: "Crear client" }));

    const post = calls.find((c) => c.method === "POST" && c.path === `${T}/api-clients`);
    expect(post?.body).toEqual({
      name: "Mi integrador",
      consumerId: "cons-1",
      allowedAuthModes: ["basic", "api_key"],
      scopes: ["reports:read", "reports:write"],
    });
    const shown = await screen.findByRole("region", { name: "Credenciales de Mi integrador" });
    const values = within(shown)
      .getAllByTestId("secret-value")
      .map((e) => e.textContent);
    expect(values).toEqual(["gcs1_SECRETO-DE-PRUEBA", "gdn_live_KID_SECRETO_CHK"]);
    expect(within(shown).getByText(/no se vuelve a mostrar/)).toBeInTheDocument();

    await user.click(within(shown).getByRole("button", { name: "Copiar API key" }));
    expect(writeText).toHaveBeenCalledWith("gdn_live_KID_SECRETO_CHK");
    expect(await within(shown).findByRole("button", { name: "Copiado" })).toBeInTheDocument();

    await user.click(within(shown).getByRole("button", { name: "Ya lo guardé" }));
    expect(screen.queryByText("gcs1_SECRETO-DE-PRUEBA")).not.toBeInTheDocument();
    expect(document.body.textContent).not.toContain("gdn_live_KID_SECRETO_CHK");
  });

  it("rota una credencial: el secreto nuevo se muestra una vez y la lista se recarga", async () => {
    const user = userEvent.setup();
    const { calls } = mount(
      "/clients",
      server((c) => {
        if (
          c.method === "POST" &&
          c.path === `${T}/api-clients/c-1/credentials/gdn_live_abc/rotate`
        ) {
          return {
            status: 200,
            body: {
              apiKey: { key: "gdn_live_NUEVA_KEY", kid: "N", hint: "nuev", generation: 2 },
              generation: 2,
            },
          };
        }
        return undefined;
      }),
    );
    await user.click(await screen.findByRole("button", { name: "Credenciales de Mi integrador" }));
    await user.click(await screen.findByRole("button", { name: "Rotar wxyz" }));
    const shown = await screen.findByRole("region", {
      name: "Credencial nueva de Mi integrador",
    });
    expect(within(shown).getByTestId("secret-value")).toHaveTextContent("gdn_live_NUEVA_KEY");
    expect(calls.find((c) => c.path.endsWith("/rotate"))?.body).toEqual({ graceSeconds: 0 });
    await user.click(within(shown).getByRole("button", { name: "Ya lo guardé" }));
    expect(screen.queryByText("gdn_live_NUEVA_KEY")).not.toBeInTheDocument();
    expect(
      calls.filter((c) => c.method === "GET" && c.path.includes("/credentials")).length,
    ).toBeGreaterThanOrEqual(2);
  });

  it("regenera el secreto del client por su endpoint propio", async () => {
    const user = userEvent.setup();
    mount(
      "/clients",
      server((c) =>
        c.method === "POST" && c.path === `${T}/api-clients/c-1/secret/regenerate`
          ? { status: 200, body: { secret: { secret: "gcs1_NUEVO", generation: 2, hint: "VO" } } }
          : undefined,
      ),
    );
    await user.click(await screen.findByRole("button", { name: "Credenciales de Mi integrador" }));
    await user.click(await screen.findByRole("button", { name: "Rotar secreto" }));
    expect(await screen.findByTestId("secret-value")).toHaveTextContent("gcs1_NUEVO");
  });

  it("revoca una credencial solo tras confirmar", async () => {
    const user = userEvent.setup();
    const { calls } = mount(
      "/clients",
      server((c) =>
        c.method === "POST" && c.path.endsWith("/revoke") ? { status: 204 } : undefined,
      ),
    );
    await user.click(await screen.findByRole("button", { name: "Credenciales de Mi integrador" }));
    await user.click(await screen.findByRole("button", { name: "Revocar wxyz" }));
    expect(calls.some((c) => c.path.endsWith("/revoke"))).toBe(false);
    await user.click(screen.getByRole("button", { name: "Confirmar" }));
    await waitFor(() => {
      expect(calls.some((c) => c.path.endsWith("/revoke"))).toBe(true);
    });
  });

  it("eliminar el client confirma, cierra el detalle y el aviso queda visible en la lista", async () => {
    const user = userEvent.setup();
    const { calls } = mount(
      "/clients",
      server((c) => (c.method === "DELETE" ? { status: 204 } : undefined)),
    );
    await user.click(await screen.findByRole("button", { name: "Credenciales de Mi integrador" }));
    await user.click(await screen.findByRole("button", { name: "Eliminar client Mi integrador" }));
    await user.click(screen.getByRole("button", { name: "Confirmar" }));
    await waitFor(() => {
      expect(calls.some((c) => c.method === "DELETE")).toBe(true);
    });
    expect(await screen.findByRole("status")).toHaveTextContent("Client eliminado.");
  });

  it("suspende el client y ofrece reactivarlo", async () => {
    const user = userEvent.setup();
    mount(
      "/clients",
      server((c) =>
        c.method === "POST" && c.path === `${T}/api-clients/c-1/status`
          ? {
              status: 200,
              body: { ...CLIENT, status: "suspended", statusReason: "Cambio desde la consola" },
            }
          : undefined,
      ),
    );
    await user.click(await screen.findByRole("button", { name: "Credenciales de Mi integrador" }));
    await user.click(await screen.findByRole("button", { name: "Suspender client" }));
    expect(await screen.findByText(/suspended \(Cambio desde la consola\)/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Activar client" })).toBeInTheDocument();
  });

  it("agrega una API key y la muestra una vez", async () => {
    const user = userEvent.setup();
    mount(
      "/clients",
      server((c) =>
        c.method === "POST" && c.path === `${T}/api-clients/c-1/credentials`
          ? {
              status: 201,
              body: { apiKey: { key: "gdn_live_OTRA", kid: "O", hint: "otra", generation: 1 } },
            }
          : undefined,
      ),
    );
    await user.click(await screen.findByRole("button", { name: "Credenciales de Mi integrador" }));
    await user.click(await screen.findByRole("button", { name: "Agregar API key" }));
    expect(await screen.findByTestId("secret-value")).toHaveTextContent("gdn_live_OTRA");
  });

  it("solo lectura: sin api-clients:update ni create no ofrece rotar, crear ni eliminar", async () => {
    const user = userEvent.setup();
    mount("/clients", server(), { permissions: ["api-clients:read", "consumers:read"] });
    await user.click(await screen.findByRole("button", { name: "Credenciales de Mi integrador" }));
    await screen.findByText("wxyz");
    expect(screen.queryByRole("button", { name: /Rotar/ })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Crear client" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Eliminar client/ })).not.toBeInTheDocument();
  });
});
