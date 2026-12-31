// Secreta del proveedor gateway: campo de solo escritura en la configuración del sitio.
import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import { mount, type Call, type Handler, type Reply } from "./test/harness";

const SITE = "/v1/admin/tenants/t-demo/captcha-sites/cs-1";
const SECRET_PATH = `${SITE}/gateway-secret`;

const site = (version: number, hasGatewaySecret: boolean): Reply => ({
  status: 200,
  body: {
    id: "cs-1",
    name: "principal",
    siteKey: "gck_demo",
    allowedHosts: ["app.example.org"],
    status: "active",
    hasGatewaySecret,
    version,
    config: { ladder: [{ minScore: 0, kind: "pow" }], powBits: { min: 12, max: 20 } },
  },
});

function setup(opts: { has?: boolean; put?: Reply; permissions?: readonly string[] } = {}) {
  const handler: Handler = (c) => {
    if (c.method === "GET" && c.path === SITE) return site(7, opts.has ?? false);
    if (c.method === "PUT" && c.path === SECRET_PATH) return opts.put ?? site(8, true);
    return undefined;
  };
  const m = mount(
    "/captcha/cs-1/config",
    handler,
    opts.permissions === undefined ? {} : { permissions: opts.permissions },
  );
  const puts = (): Call[] => m.calls.filter((c) => c.method === "PUT");
  return { ...m, puts };
}

const field = (): Promise<HTMLElement> => screen.findByLabelText("Secreta nueva del proveedor");
const reason = (): HTMLElement => screen.getByLabelText("Motivo (secreta del proveedor)");
const fill = async (): Promise<void> => {
  await userEvent.type(await field(), "s3creta-falsa");
  await userEvent.type(reason(), "alta del proveedor");
};

describe("captcha: secreta del proveedor gateway", () => {
  it("el campo es de solo escritura: contraseña, vacío y sin autocompletar", async () => {
    setup({ has: true });
    const input = await field();
    expect(input).toHaveValue("");
    expect(input).toHaveAttribute("type", "password");
    expect(input).toHaveAttribute("autocomplete", "new-password");
    expect(screen.getByRole("button", { name: "Reemplazar secreta" })).toBeInTheDocument();
  });

  it("carga por el endpoint propio con motivo e If-Match, limpia y refresca el estado", async () => {
    const { puts } = setup();
    await fill();
    await userEvent.click(screen.getByRole("button", { name: "Cargar secreta" }));
    expect(await screen.findByText("Secreta cargada.")).toBeInTheDocument();
    expect(puts()).toHaveLength(1);
    expect(puts()[0]?.path).toBe(SECRET_PATH);
    expect(puts()[0]?.body).toEqual({ secret: "s3creta-falsa", reason: "alta del proveedor" });
    expect(puts()[0]?.headers?.["If-Match"]).toBe('"7"');
    expect(await field()).toHaveValue("");
    expect(reason()).toHaveValue("");
    expect(screen.getByRole("button", { name: "Reemplazar secreta" })).toBeInTheDocument();
    expect(screen.getByText(/Sitio principal · versión 8/)).toBeInTheDocument();
  });

  it("conserva los cambios sin guardar del formulario y confirma el reemplazo", async () => {
    setup({ has: true });
    await fill();
    const bits = screen.getByLabelText("Bits mínimos");
    await userEvent.clear(bits);
    await userEvent.type(bits, "14");
    await userEvent.click(screen.getByRole("button", { name: "Reemplazar secreta" }));
    expect(await screen.findByText("Secreta reemplazada.")).toBeInTheDocument();
    expect(screen.getByLabelText("Bits mínimos")).toHaveValue(14);
  });

  it("sin secreta o sin motivo no envía nada", async () => {
    const { puts } = setup();
    await field();
    await userEvent.click(screen.getByRole("button", { name: "Cargar secreta" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("Escribí la secreta del proveedor.");
    await userEvent.type(await field(), "x");
    await userEvent.click(screen.getByRole("button", { name: "Cargar secreta" }));
    expect(screen.getByRole("alert")).not.toHaveTextContent("Escribí la secreta");
    expect(puts()).toHaveLength(0);
  });

  it("muestra el error del servidor y no da por guardada la secreta", async () => {
    setup({ put: { status: 500 } });
    await fill();
    await userEvent.click(screen.getByRole("button", { name: "Cargar secreta" }));
    expect(await screen.findByRole("alert")).toBeInTheDocument();
    expect(screen.queryByText("Secreta cargada.")).not.toBeInTheDocument();
    expect(await field()).toHaveValue("s3creta-falsa");
  });

  it("412: ofrece recargar", async () => {
    setup({ put: { status: 412, body: { code: "VERSION_CONFLICT" } } });
    await fill();
    await userEvent.click(screen.getByRole("button", { name: "Cargar secreta" }));
    expect(await screen.findByRole("button", { name: /Recargar/ })).toBeInTheDocument();
    expect(screen.queryByText("Secreta cargada.")).not.toBeInTheDocument();
  });

  it("sin captcha:update no se ofrece el campo", async () => {
    setup({ permissions: ["captcha:read"] });
    await screen.findByLabelText("Bits mínimos");
    await waitFor(() => {
      expect(screen.queryByLabelText("Secreta nueva del proveedor")).not.toBeInTheDocument();
    });
  });
});
