// Avisos no bloqueantes (jsdom): paso `notice` tras el login (contraseña por vencer, nombre
// faltante), "Más tarde" continúa el flujo, nada se muestra sin autenticar, y en "Mi cuenta" el
// banner de vencimiento, el aviso de nombre y la edición del nombre.
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import { App } from "./App";
import { AccountApi } from "./api/account";
import { GuardianApi } from "./api/client";
import { fakeFetch, VIEW, type Handler } from "./test/fakeServer";

const ID = "interaction-id-0123456789";
const RESUME = `http://localhost:3000/oauth2/authorize/resume?interaction_id=${ID}`;

function setup(location: { pathname: string; search?: string }, handler: Handler) {
  const srv = fakeFetch(handler);
  const go = vi.fn<(url: string) => void>();
  render(
    <App
      api={new GuardianApi(srv.fetch)}
      initial={{ pathname: location.pathname, search: location.search ?? "" }}
      go={go}
    />,
  );
  return { ...srv, go };
}

const NOTICES = {
  passwordExpiresAt: "2026-03-11T12:00:00.000Z",
  passwordDaysRemaining: 10,
  passwordExpiryWarning: true,
  missingName: false,
  continue: { next: "resume", resumeUrl: RESUME },
};

const login: Handler = (c) => {
  if (c.method === "GET" && c.path === `/v1/interactions/${ID}`) return { status: 200, body: VIEW };
  if (c.path.endsWith("/login")) return { status: 200, body: { next: "notice" } };
  if (c.path.endsWith("/notices")) return { status: 200, body: NOTICES };
  return undefined;
};

describe("paso de aviso tras el login", () => {
  it("login exitoso con aviso: navega a /notice; muestra días y fecha; no bloquea", async () => {
    const user = userEvent.setup();
    const { go, calls } = setup({ pathname: "/login", search: `?interaction_id=${ID}` }, login);
    await user.type(await screen.findByLabelText("Correo electrónico"), "ana@example.com");
    await user.type(screen.getByLabelText("Contraseña"), "una clave larga 2026");
    await user.click(screen.getByRole("button", { name: "Ingresar" }));
    expect(
      await screen.findByRole("heading", { level: 1, name: "Antes de continuar" }),
    ).toHaveFocus();
    const status = screen.getByRole("status");
    expect(status).toHaveTextContent("Tu contraseña vence en 10 días");
    expect(screen.getByRole("link", { name: "Cambiar ahora" })).toHaveAttribute(
      "href",
      "/account?lang=es#account-password",
    );
    expect(calls.some((c) => c.path.endsWith("/notices"))).toBe(true);
    expect(go).not.toHaveBeenCalled();
  });

  it("'Más tarde' continúa el flujo OAuth (resume) sin tocar nada más", async () => {
    const user = userEvent.setup();
    const { go, calls } = setup({ pathname: "/notice", search: `?interaction_id=${ID}` }, login);
    await user.click(await screen.findByRole("button", { name: "Más tarde" }));
    expect(go).toHaveBeenCalledWith(`/oauth2/authorize/resume?interaction_id=${ID}`);
    expect(calls.filter((c) => c.method !== "GET")).toEqual([]);
  });

  it("'Más tarde' con consentimiento pendiente va a la pantalla de consentimiento", async () => {
    const user = userEvent.setup();
    setup({ pathname: "/notice", search: `?interaction_id=${ID}` }, (c) =>
      c.path.endsWith("/notices")
        ? { status: 200, body: { ...NOTICES, continue: { next: "consent" } } }
        : c.path === `/v1/interactions/${ID}`
          ? { status: 200, body: { ...VIEW, step: "consent" } }
          : undefined,
    );
    await user.click(await screen.findByRole("button", { name: "Más tarde" }));
    expect(await screen.findByRole("heading", { level: 1, name: /acceso/i })).toBeInTheDocument();
  });

  it("nombre faltante: aviso con enlace para completarlo; sin vencimiento no muestra 'Cambiar ahora'", async () => {
    setup({ pathname: "/notice", search: `?interaction_id=${ID}` }, (c) =>
      c.path.endsWith("/notices")
        ? {
            status: 200,
            body: { missingName: true, passwordExpiryWarning: false, continue: NOTICES.continue },
          }
        : undefined,
    );
    expect(await screen.findByRole("status")).toHaveTextContent("no tiene un nombre");
    expect(screen.getByRole("link", { name: "Completar mi nombre" })).toHaveAttribute(
      "href",
      "/account?lang=es#account-profile",
    );
    expect(screen.queryByRole("link", { name: "Cambiar ahora" })).not.toBeInTheDocument();
  });

  it("sin autenticar (404): no revela nada, solo un error genérico", async () => {
    setup({ pathname: "/notice", search: `?interaction_id=${ID}` }, (c) =>
      c.path.endsWith("/notices") ? { status: 404 } : undefined,
    );
    expect(await screen.findByRole("alert")).toHaveTextContent(/vencid|expir|inválid|sesión/i);
    expect(screen.queryByRole("status")).not.toBeInTheDocument();
    expect(screen.queryByText(/contraseña vence/)).not.toBeInTheDocument();
  });

  it("sin interaction_id: error genérico", async () => {
    setup({ pathname: "/notice" }, () => undefined);
    expect(await screen.findByRole("alert")).toBeInTheDocument();
  });
});

const ME = {
  subject: "u-1",
  email: "ana@example.com",
  displayName: "Ana",
  emailVerified: true,
  hasPassword: true,
  passwordExpiryWarning: false,
  missingName: false,
  tenant: { id: "t-1", slug: "demo", name: "Demo Corp" },
  mfa: {
    mode: "optional",
    allowedFactors: [],
    factors: [],
    recoveryRemaining: 0,
    passkeyLogin: false,
  },
};

function account(me: Record<string, unknown>, onPatch?: (body: unknown) => Response | undefined) {
  const calls: { method: string; path: string; body: unknown }[] = [];
  let current = me;
  const doFetch = (path: string, init: RequestInit = {}): Promise<Response> => {
    const method = init.method ?? "GET";
    const body = typeof init.body === "string" ? (JSON.parse(init.body) as unknown) : undefined;
    calls.push({ method, path, body });
    const json = (status: number, b: unknown): Response =>
      new Response(JSON.stringify(b), { status, headers: { "Content-Type": "application/json" } });
    if (path === "/v1/me" && method === "PATCH") {
      const custom = onPatch?.(body);
      if (custom !== undefined) return Promise.resolve(custom);
      const name = (body as { displayName: string }).displayName;
      current = { ...current, displayName: name, missingName: false };
      return Promise.resolve(json(200, { displayName: name }));
    }
    if (path === "/v1/me") return Promise.resolve(json(200, current));
    if (path === "/v1/me/sessions") return Promise.resolve(json(200, { items: [] }));
    return Promise.resolve(json(404, {}));
  };
  render(
    <App
      accountApi={new AccountApi(doFetch)}
      initial={{ pathname: "/account", search: "" }}
      go={vi.fn()}
    />,
  );
  return { calls };
}

describe("Mi cuenta: avisos y nombre", () => {
  it("banner de vencimiento con los días restantes y enlace al cambio de contraseña", async () => {
    account({
      ...ME,
      passwordExpiryWarning: true,
      passwordDaysRemaining: 1,
      passwordExpiresAt: "2026-03-02T12:00:00.000Z",
    });
    const banner = await screen.findByRole("region", { name: "Avisos de tu cuenta" });
    expect(within(banner).getByRole("status")).toHaveTextContent("vence mañana");
    expect(within(banner).getByRole("link", { name: "Cambiar contraseña" })).toHaveAttribute(
      "href",
      "#account-password",
    );
  });

  it("sin aviso del servidor no hay banner (aunque haya días restantes)", async () => {
    account({ ...ME, passwordDaysRemaining: 50, passwordExpiresAt: "2026-05-01T00:00:00.000Z" });
    await screen.findByRole("heading", { name: "Perfil" });
    expect(screen.queryByRole("region", { name: "Avisos de tu cuenta" })).not.toBeInTheDocument();
  });

  it("nombre faltante: aviso con enlace; el email no es editable", async () => {
    account({ ...ME, displayName: null, missingName: true });
    const banner = await screen.findByRole("region", { name: "Avisos de tu cuenta" });
    expect(within(banner).getByRole("link", { name: "Completar mi nombre" })).toHaveAttribute(
      "href",
      "#account-profile",
    );
    // estilo de botón (sin el subrayado de un enlace suelto) y el CSS lo quita de los <a> botón
    expect(within(banner).getByRole("link", { name: "Completar mi nombre" })).toHaveClass(
      "gd-button",
    );
    expect(readFileSync(join(process.cwd(), "src", "styles.css"), "utf8")).toMatch(
      /a\.gd-button\s*\{[^}]*text-decoration:\s*none/,
    );
    expect(screen.getByText("Sin nombre")).toBeInTheDocument();
    expect(screen.queryByLabelText("Correo electrónico")).not.toBeInTheDocument();
    expect(screen.getByText("ana@example.com")).toBeInTheDocument();
  });

  it("edita el nombre con PATCH /v1/me (solo displayName), confirma y recarga", async () => {
    const user = userEvent.setup();
    const { calls } = account({ ...ME, displayName: null, missingName: true });
    const input = await screen.findByLabelText("Nombre para mostrar");
    await user.type(input, "Ana María");
    await user.click(screen.getByRole("button", { name: "Guardar nombre" }));
    await waitFor(() => {
      expect(calls.find((c) => c.method === "PATCH")?.body).toEqual({ displayName: "Ana María" });
    });
    expect(await screen.findByText("Nombre actualizado.")).toBeInTheDocument();
    await waitFor(() => {
      expect(screen.queryByRole("region", { name: "Avisos de tu cuenta" })).not.toBeInTheDocument();
    });
  });

  it("un 400 del servidor muestra el error de validación en el campo", async () => {
    const user = userEvent.setup();
    account({ ...ME }, () => new Response("{}", { status: 400 }));
    const input = await screen.findByLabelText("Nombre para mostrar");
    await user.clear(input);
    await user.type(input, "<b>");
    await user.click(screen.getByRole("button", { name: "Guardar nombre" }));
    expect(await screen.findByText(/El nombre no es válido/)).toBeInTheDocument();
    expect(input).toHaveAttribute("aria-invalid", "true");
  });
});
