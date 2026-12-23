// Sesión BFF, navegación por permisos, step-up (RFC 9470) y errores genéricos de la consola.
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import { mount, page } from "./test/harness";

const TENANT = {
  id: "t-demo",
  slug: "demo",
  name: "Demo",
  status: "active",
  createdAt: "2026-01-01T00:00:00Z",
  passkeyLogin: false,
  mfa: null,
};

describe("sesión", () => {
  it("sin sesión inicia el login BFF una sola vez con el cliente de la consola y vuelve a la misma ruta", async () => {
    const { go } = mount("/clients", () => undefined, { me: { status: 401 } });
    await waitFor(() => {
      expect(go).toHaveBeenCalledWith(
        "/v1/bff/login?client_id=guardian-console&return_to=%2Fclients",
      );
    });
    expect(go).toHaveBeenCalledTimes(1);
  });

  it("con login=failed muestra el error y un botón; no redirige solo (sin bucle)", async () => {
    const user = userEvent.setup();
    const { go } = mount("/", () => undefined, { me: { status: 401 }, search: "?login=failed" });
    expect(await screen.findByRole("alert")).toHaveTextContent("No pudimos iniciar tu sesión");
    expect(go).not.toHaveBeenCalled();
    await user.click(screen.getByRole("button", { name: "Iniciar sesión" }));
    expect(go).toHaveBeenCalledTimes(1);
  });

  it("un error del servidor al cargar la sesión avisa y no redirige", async () => {
    const { go } = mount("/", () => undefined, { me: { status: 500 } });
    expect(await screen.findByRole("alert")).toBeInTheDocument();
    expect(go).not.toHaveBeenCalled();
  });

  it("muestra quién sos y los permisos; el menú solo tiene lo que podés ver", async () => {
    mount("/", () => undefined, { permissions: ["users:read", "audit:read"] });
    const heading = await screen.findByRole("heading", { level: 1, name: "Inicio" });
    await waitFor(() => {
      expect(heading).toHaveFocus();
    });
    expect(screen.getAllByText("admin@example.com").length).toBeGreaterThan(0);
    const nav = screen.getByRole("navigation", { name: "Secciones" });
    expect(
      within(nav)
        .getAllByRole("link")
        .map((a) => a.textContent),
    ).toEqual(["Inicio", "Usuarios", "Auditoría"]);
    expect(screen.getByLabelText("Permisos concedidos")).toHaveTextContent("users:read");
  });

  it("una ruta sin permiso no muestra la pantalla", async () => {
    mount("/tenants", () => undefined, { permissions: ["users:read"] });
    expect(await screen.findByText("No tenés permiso para ver esta pantalla.")).toBeInTheDocument();
  });

  it("ruta desconocida: no encontrado", async () => {
    mount("/nada", () => undefined);
    expect(await screen.findByText("La pantalla no existe.")).toBeInTheDocument();
  });

  it("navega por el menú sin recargar y marca la sección actual", async () => {
    const user = userEvent.setup();
    mount("/", (c) => (c.path.startsWith("/v1/admin/tenants/t-demo/users") ? page([]) : undefined));
    await user.click(await screen.findByRole("link", { name: "Usuarios" }));
    expect(await screen.findByRole("heading", { level: 1, name: "Usuarios" })).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Usuarios" })).toHaveAttribute("aria-current", "page");
    expect(window.location.pathname).toBe("/users");
  });

  it("cerrar sesión llama al logout BFF y vuelve al inicio", async () => {
    const user = userEvent.setup();
    const { calls, go } = mount("/", (c) =>
      c.path === "/oauth2/logout" ? { status: 204 } : undefined,
    );
    await user.click(await screen.findByRole("button", { name: "Cerrar sesión" }));
    await waitFor(() => {
      expect(go).toHaveBeenCalledWith("/");
    });
    expect(calls.some((c) => c.method === "POST" && c.path === "/oauth2/logout")).toBe(true);
  });

  it("el tenant de operación se puede cambiar y las pantallas lo usan", async () => {
    const user = userEvent.setup();
    const { calls } = mount("/tenants", (c) => {
      if (c.path === "/v1/admin/tenants") {
        return page([TENANT, { ...TENANT, id: "t-otro", slug: "otro", name: "Otro" }]);
      }
      return c.path.includes("/users") ? page([]) : undefined;
    });
    await user.click(await screen.findByRole("button", { name: "Operar sobre otro" }));
    expect(screen.getByText(/operando sobre Otro \(otro\)/)).toBeInTheDocument();
    expect(screen.queryByText(/t-otro/)).not.toBeInTheDocument(); // nunca el id opaco
    await user.click(screen.getByRole("link", { name: "Inicio" }));
    expect(await screen.findByText("Otro (otro)", { selector: "dd" })).toBeInTheDocument();
    await user.click(screen.getByRole("link", { name: "Tenants" }));
    await user.click(screen.getByRole("link", { name: "Usuarios" }));
    await waitFor(() => {
      expect(calls.some((c) => c.path.startsWith("/v1/admin/tenants/t-otro/users"))).toBe(true);
    });
  });
});

describe("step-up (RFC 9470)", () => {
  it("una operación que exige MFA reciente muestra el aviso global y reautentica con acr_values y max_age", async () => {
    const user = userEvent.setup();
    const { go } = mount("/tenants", (c) => {
      if (c.path === "/v1/admin/tenants" && c.method === "GET") return page([TENANT]);
      if (c.method === "PATCH") {
        return {
          status: 401,
          headers: {
            "WWW-Authenticate":
              'Bearer error="insufficient_user_authentication", acr_values="urn:guardian:acr:2", max_age="900"',
          },
        };
      }
      return undefined;
    });
    await user.click(await screen.findByRole("button", { name: "Editar demo" }));
    await user.click(screen.getByRole("button", { name: "Guardar cambios" }));
    expect(
      await screen.findByRole("region", { name: "Reautenticación requerida" }),
    ).toBeInTheDocument();
    expect(screen.queryByRole("alert")).not.toBeInTheDocument(); // no es un error de pantalla
    await user.click(screen.getByRole("button", { name: "Verificar de nuevo" }));
    const url = new URL(go.mock.calls[0]?.[0] ?? "", "http://x");
    expect(url.pathname).toBe("/v1/bff/login");
    expect(url.searchParams.get("acr_values")).toBe("urn:guardian:acr:2");
    expect(url.searchParams.get("max_age")).toBe("900");
    expect(url.searchParams.get("return_to")).toBe("/tenants");
  });

  it("un 401 a mitad de operación (sesión perdida) vuelve al login en vez de mostrar un error crudo", async () => {
    const user = userEvent.setup();
    const { go } = mount("/users", (c) => {
      if (c.method === "GET" && c.path.includes("/users")) return page([]);
      if (c.method === "GET" && c.path.includes("/roles")) return page([]);
      if (c.method === "POST") return { status: 401 };
      return undefined;
    });
    await user.type(await screen.findByLabelText("Correo electrónico"), "nuevo@example.com");
    await user.click(screen.getByRole("button", { name: "Crear usuario" }));
    await waitFor(() => {
      expect(go).toHaveBeenCalledWith(expect.stringContaining("/v1/bff/login"));
    });
  });
});
