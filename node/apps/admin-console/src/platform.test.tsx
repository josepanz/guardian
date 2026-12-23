// Captcha, master keys, proveedores, auditoría y aprobaciones (maker-checker) de la consola.
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { mount, page } from "./test/harness";

const T = "/v1/admin/tenants/t-demo";

beforeEach(() => {
  Object.defineProperty(navigator, "clipboard", {
    value: { writeText: vi.fn(() => Promise.resolve()) },
    configurable: true,
  });
});

describe("captcha", () => {
  const site = {
    id: "cs-1",
    name: "web",
    siteKey: "gck_site",
    allowedHosts: ["app.example.com"],
    status: "active",
    hasGatewaySecret: false,
    secretGraceUntil: null,
  };

  it("crea un sitio y muestra su secreta una sola vez; rota la secreta y la sitekey", async () => {
    const user = userEvent.setup();
    const { calls } = mount("/captcha", (c) => {
      if (c.method === "GET") return page([site]);
      if (c.path.endsWith("/rotate-secret")) {
        return { status: 200, body: { ...site, secret: "SECRETA-ROTADA" } };
      }
      if (c.path.endsWith("/rotate-sitekey")) return { status: 200, body: site };
      if (c.method === "POST") return { status: 201, body: { ...site, secret: "SECRETA-NUEVA" } };
      return undefined;
    });
    await user.type(await screen.findByLabelText("Nombre del sitio"), "otro");
    await user.type(
      screen.getByRole("textbox", { name: /Hosts permitidos/ }),
      "a.example.com, b.example.com",
    );
    await user.click(screen.getByRole("button", { name: "Crear sitio" }));
    const shown = await screen.findByRole("region", { name: "Secreta del sitio otro" });
    expect(within(shown).getByTestId("secret-value")).toHaveTextContent("SECRETA-NUEVA");
    expect(calls.find((c) => c.method === "POST")?.body).toEqual({
      name: "otro",
      allowedHosts: ["a.example.com", "b.example.com"],
    });
    await user.click(within(shown).getByRole("button", { name: "Ya lo guardé" }));
    expect(screen.queryByText("SECRETA-NUEVA")).not.toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Rotar secreta de web" }));
    expect(await screen.findByTestId("secret-value")).toHaveTextContent("SECRETA-ROTADA");
    await user.click(screen.getByRole("button", { name: "Rotar sitekey de web" }));
    await waitFor(() => {
      expect(calls.some((c) => c.path.endsWith("/rotate-sitekey"))).toBe(true);
    });
  });
});

describe("plataforma", () => {
  it("master keys: versión, estado y KCV, sin material de clave", async () => {
    mount("/master-keys", (c) =>
      c.path === "/v1/admin/master-keys"
        ? {
            status: 200,
            body: {
              items: [
                {
                  version: 2,
                  state: "active",
                  kcv: "a1b2c3",
                  provider: "file",
                  activatedAt: "2026-01-01T00:00:00Z",
                  retiredAt: null,
                },
                {
                  version: 1,
                  state: "verify_only",
                  kcv: "ffeedd",
                  provider: "file",
                  activatedAt: null,
                  retiredAt: null,
                },
              ],
            },
          }
        : undefined,
    );
    const table = await screen.findByRole("table", { name: "Master keys" });
    expect(await within(table).findByText("a1b2c3")).toBeInTheDocument();
    expect(within(table).getByText("verify_only")).toBeInTheDocument();
    expect(screen.getByText(/no recibe ni muestra material de clave/)).toBeInTheDocument();
  });

  it("proveedores: cadena y circuito por canal, y ledger con destinatario enmascarado", async () => {
    mount("/providers", (c) => {
      if (c.path === "/v1/admin/notification-providers") {
        return {
          status: 200,
          body: {
            channels: [
              { channel: "sms", providers: [] },
              {
                channel: "email",
                providers: [
                  { name: "smtp", state: "closed" },
                  { name: "ses", state: "open" },
                ],
              },
            ],
          },
        };
      }
      if (c.path === `${T}/notifications`) {
        return page([
          {
            id: "n1",
            at: "2026-01-01T00:00:00Z",
            channel: "email",
            provider: "smtp",
            recipient: "a***@example.com",
            template: "otp",
            status: "sent",
            attempt: 1,
          },
        ]);
      }
      return undefined;
    });
    expect(await screen.findByText("smtp — circuito closed")).toBeInTheDocument();
    expect(screen.getByText("ses — circuito open")).toBeInTheDocument();
    expect(screen.getByText("Sin proveedores configurados.")).toBeInTheDocument();
    expect(await screen.findByText("a***@example.com")).toBeInTheDocument();
  });

  it("proveedores: un 403 se informa sin texto del servidor", async () => {
    mount("/providers", (c) =>
      c.path === "/v1/admin/notification-providers"
        ? { status: 403, body: { message: "detalle interno" } }
        : undefined,
    );
    expect(await screen.findByText(/No tenés permiso/)).toBeInTheDocument();
    expect(document.body.textContent).not.toContain("detalle interno");
  });
});

describe("auditoría", () => {
  const events = (from: number, to: number): unknown[] =>
    Array.from({ length: from - to + 1 }, (_v, i) => ({
      seq: from - i,
      at: "2026-01-01T00:00:00Z",
      actor: "user:u1",
      action: "admin.users.create",
      resource: `user:${String(from - i)}`,
      outcome: "success",
      reason: "",
      hash: "h".repeat(64),
    }));

  it("lista, pagina con el cursor y filtra por acción y resultado", async () => {
    const user = userEvent.setup();
    const { calls } = mount("/audit", (c) => {
      if (c.method === "GET" && c.path.startsWith(`${T}/audit`)) {
        const url = new URL(c.path, "http://x");
        if (url.searchParams.get("before") === "3") {
          return { status: 200, body: { items: events(2, 1), nextBefore: null } };
        }
        return { status: 200, body: { items: events(5, 3), nextBefore: 3 } };
      }
      return undefined;
    });
    expect(await screen.findByText("user:5")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Cargar más" }));
    expect(await screen.findByText("user:1")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Cargar más" })).not.toBeInTheDocument();
    await user.type(screen.getByLabelText("Acción (prefijo)"), "admin.roles");
    await user.selectOptions(screen.getByLabelText("Resultado"), "denied");
    await user.click(screen.getByRole("button", { name: "Filtrar" }));
    await waitFor(() => {
      const last = calls.filter((c) => c.path.startsWith(`${T}/audit`)).at(-1);
      const q = new URL(last?.path ?? "", "http://x").searchParams;
      expect(q.get("action")).toBe("admin.roles");
      expect(q.get("outcome")).toBe("denied");
    });
  });

  it("verifica la cadena: íntegra con su longitud, o rota con alerta", async () => {
    const user = userEvent.setup();
    let ok = true;
    mount("/audit", (c) => {
      if (c.method === "POST" && c.path === `${T}/audit/verify`) {
        return {
          status: 200,
          body: ok
            ? { ok: true, length: 42, head: "abcdef0123456789".repeat(4) }
            : { ok: false, code: "CHAIN_BROKEN" },
        };
      }
      return page([]);
    });
    await user.click(await screen.findByRole("button", { name: "Verificar cadena" }));
    expect(await screen.findByRole("status")).toHaveTextContent("Cadena íntegra: 42 eventos");
    ok = false;
    await user.click(screen.getByRole("button", { name: "Verificar cadena" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("Cadena rota");
    expect(screen.getByRole("alert")).toHaveTextContent("CHAIN_BROKEN");
  });

  it("sin audit:verify no ofrece verificar", async () => {
    mount("/audit", () => page([]), { permissions: ["audit:read"] });
    await screen.findByRole("heading", { level: 1, name: "Auditoría" });
    expect(screen.queryByRole("button", { name: "Verificar cadena" })).not.toBeInTheDocument();
  });
});

describe("aprobaciones (maker-checker)", () => {
  const POLICY = {
    enabled: true,
    source: "tenant",
    actions: ["role.assign"],
    available: ["tenant.create", "role.assign", "permission.grant"],
    mandatory: ["master-key.rotate", "master-key.retire"],
  };
  const pending = {
    id: "m1",
    action: "role.assign",
    status: "pending",
    requestedBy: "user:u2",
    decidedBy: null,
    expiresAt: "2026-02-01T00:00:00Z",
  };

  it("aprueba y rechaza solicitudes pendientes", async () => {
    const user = userEvent.setup();
    const { calls } = mount("/approvals", (c) => {
      if (c.path === `${T}/maker-checker/policy`) return { status: 200, body: POLICY };
      if (c.method === "GET") {
        return page([pending, { ...pending, id: "m2", status: "approved", decidedBy: "user:u3" }]);
      }
      if (c.method === "POST") return { status: 200, body: pending };
      return undefined;
    });
    await user.click(await screen.findByRole("button", { name: "Aprobar Asignar rol" }));
    await waitFor(() => {
      expect(calls.some((c) => c.path === `${T}/maker-checker/m1/approve`)).toBe(true);
    });
    await user.click(await screen.findByRole("button", { name: "Rechazar Asignar rol" }));
    await waitFor(() => {
      expect(calls.some((c) => c.path === `${T}/maker-checker/m1/reject`)).toBe(true);
    });
    // Solo la solicitud pendiente tiene acciones.
    expect(screen.getAllByRole("button", { name: /Aprobar|Rechazar/ })).toHaveLength(2);
  });

  it("muestra etiquetas legibles y, para una acción desconocida, su código", async () => {
    mount("/approvals", (c) => {
      if (c.path === `${T}/maker-checker/policy`) return { status: 200, body: POLICY };
      return page([pending, { ...pending, id: "m9", action: "cosa.rara", status: "approved" }]);
    });
    const cells = await screen.findAllByRole("cell", { name: /^(Asignar rol|cosa\.rara)$/ });
    expect(cells.map((c) => c.textContent)).toEqual(["Asignar rol", "cosa.rara"]);
    expect(screen.queryByText("role.assign")).not.toBeInTheDocument();
    expect(screen.getByLabelText("Crear tenant")).toBeInTheDocument(); // política también legible
  });

  it("si el backend rechaza (p. ej. aprobarte a vos mismo) muestra un 403 genérico", async () => {
    const user = userEvent.setup();
    mount("/approvals", (c) => {
      if (c.path === `${T}/maker-checker/policy`) return { status: 200, body: POLICY };
      return c.method === "POST" ? { status: 403 } : page([pending]);
    });
    await user.click(await screen.findByRole("button", { name: "Aprobar Asignar rol" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("No tenés permiso");
  });
});
