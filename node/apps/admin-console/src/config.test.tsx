// Configuración operativa: política de login, proveedores de notificación (secretos de solo
// escritura), master keys (rotar, retirar, verificar), auditoría unificada y de datos con diff.
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import { mount, page, type Call, type Reply } from "./test/harness";

const T = "/v1/admin/tenants/t-demo";
const body = (c: Call | undefined): Record<string, unknown> =>
  (c?.body ?? {}) as Record<string, unknown>;

describe("política de login", () => {
  const view = (cfg: Record<string, number>) => ({
    configured: cfg,
    effective: { maxFailedAttempts: 5, lockoutSeconds: 60, lockoutMaxSeconds: 900, ...cfg },
    defaults: { maxFailedAttempts: 5, lockoutSeconds: 60, lockoutMaxSeconds: 900 },
  });
  const ipView = {
    configured: {},
    effective: { ipMaxFailedAttempts: 20, ipLockoutSeconds: 60, ipLockoutMaxSeconds: 3600 },
    defaults: { ipMaxFailedAttempts: 20, ipLockoutSeconds: 60, ipLockoutMaxSeconds: 3600 },
  };

  it("muestra lo efectivo y el entorno, y guarda solo los campos completados", async () => {
    const user = userEvent.setup();
    const { calls } = mount("/login-policy", (c) => {
      if (c.path === `${T}/login-policy`) {
        return c.method === "PUT"
          ? { status: 200, body: view({ maxFailedAttempts: 3 }) }
          : { status: 200, body: view({}) };
      }
      if (c.path === "/v1/admin/platform/login-policy") return { status: 200, body: ipView };
      return undefined;
    });
    const field = await screen.findByLabelText("Intentos fallidos antes de bloquear");
    expect(field).toHaveValue(null);
    expect(screen.getAllByText(/Efectivo: 5 · Entorno: 5/).length).toBeGreaterThan(0);
    await user.type(field, "3");
    await user.click(screen.getByRole("button", { name: "Guardar política del tenant" }));
    await waitFor(() => {
      expect(calls.find((c) => c.method === "PUT")?.body).toEqual({ maxFailedAttempts: 3 });
    });
    expect(await screen.findByText("Política guardada.")).toBeInTheDocument();
    expect(
      await screen.findByLabelText("Intentos fallidos por IP antes de bloquear"),
    ).toBeInTheDocument();
  });

  it("un 422 muestra las razones cerradas del servidor, sin texto libre", async () => {
    const user = userEvent.setup();
    mount("/login-policy", (c) => {
      if (c.method === "PUT")
        return {
          status: 422,
          body: {
            code: "LOGIN_POLICY_INVALID",
            reasons: ["MAX_BELOW_BASE:lockoutMaxSeconds", "<script>"],
          },
        };
      if (c.path === `${T}/login-policy`) return { status: 200, body: view({}) };
      if (c.path === "/v1/admin/platform/login-policy") return { status: 200, body: ipView };
      return undefined;
    });
    await user.type(await screen.findByLabelText("Bloqueo máximo (segundos)"), "1");
    await user.click(screen.getByRole("button", { name: "Guardar política del tenant" }));
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Los datos no son válidos (MAX_BELOW_BASE:lockoutMaxSeconds).",
    );
    expect(document.body.textContent).not.toContain("<script>");
  });

  it("sin permiso de escritura queda de solo lectura", async () => {
    mount("/login-policy", () => ({ status: 200, body: view({}) }), {
      permissions: ["login-policy:read"],
    });
    await screen.findByLabelText("Intentos fallidos antes de bloquear");
    expect(screen.queryByRole("button", { name: /Guardar/ })).not.toBeInTheDocument();
    expect(screen.queryByText("Política de plataforma (por IP)")).not.toBeInTheDocument();
  });
});

describe("proveedores de notificación", () => {
  const provider = {
    id: "np-1",
    channel: "email",
    type: "smtp",
    name: "correo-principal",
    priority: 10,
    status: "active",
    settings: { host: "smtp.example.com", port: 587, from: "no-reply@example.com" },
    secretConfigured: true,
    createdAt: "2026-01-01T00:00:00Z",
    updatedAt: "2026-01-01T00:00:00Z",
    deletedAt: null,
  };
  const deleted = {
    ...provider,
    id: "np-2",
    name: "viejo",
    status: "deleted",
    deletedAt: "2026-02-01T00:00:00Z",
  };
  const list = (c: Call): Reply | undefined =>
    c.method === "GET" && c.path.startsWith("/v1/admin/notification-providers")
      ? {
          status: 200,
          body: {
            channels: [
              {
                channel: "email",
                source: "database",
                providers: [{ name: "correo-principal", state: "closed" }],
              },
            ],
            items: c.path.includes("includeDeleted=true") ? [provider, deleted] : [provider],
            nextCursor: null,
          },
        }
      : undefined;

  it("lista con el secreto solo como 'configurado' y nunca lo muestra", async () => {
    mount("/providers", list);
    expect(await screen.findByText("configurado")).toBeInTheDocument();
    expect(await screen.findByText(/correo-principal — circuito closed/)).toBeInTheDocument();
    expect(document.body.textContent).not.toMatch(/password|authToken|apiKey":/);
  });

  it("crea un proveedor: el secreto va en `secret`, el resto en `settings`; maker-checker queda pendiente", async () => {
    const user = userEvent.setup();
    const { calls } = mount("/providers", (c) => {
      if (c.method === "POST" && c.path === "/v1/admin/notification-providers")
        return { status: 202, body: { status: "pending", requestId: "r-1" } };
      return list(c);
    });
    await user.type(await screen.findByLabelText("Nombre del proveedor"), "otro-smtp");
    await user.type(screen.getByLabelText("Host SMTP"), "smtp2.example.com");
    await user.type(screen.getByLabelText("Remitente (correo)"), "a@example.com");
    const secret = screen.getByLabelText(/Contraseña \(solo escritura\)/);
    expect(secret).toHaveAttribute("type", "password");
    await user.type(secret, "s3cr3t");
    await user.click(screen.getByRole("button", { name: "Crear proveedor" }));
    expect(await screen.findByText(/pendiente de aprobación/)).toBeInTheDocument();
    const post = calls.find((c) => c.method === "POST");
    expect(post?.body).toEqual({
      channel: "email",
      type: "smtp",
      name: "otro-smtp",
      settings: { host: "smtp2.example.com", from: "a@example.com" },
      secret: { password: "s3cr3t" },
    });
    // El valor tecleado no queda en el DOM tras el envío.
    expect(document.body.textContent).not.toContain("s3cr3t");
  });

  it("al editar, el secreto vacío se conserva (no viaja) y uno nuevo viaja", async () => {
    const user = userEvent.setup();
    const { calls } = mount("/providers", (c) => {
      if (c.method === "PATCH") return { status: 200, body: provider };
      return list(c);
    });
    await user.click(await screen.findByRole("button", { name: "Editar correo-principal" }));
    const form = await screen.findByRole("region", { name: "Editar correo-principal" });
    expect(within(form).getByLabelText(/Contraseña \(solo escritura\)/)).toHaveValue("");
    expect(within(form).getByText(/vacío lo conserva/)).toBeInTheDocument();
    await user.click(within(form).getByRole("button", { name: "Guardar proveedor" }));
    await waitFor(() => {
      expect(calls.some((c) => c.method === "PATCH")).toBe(true);
    });
    expect(body(calls.find((c) => c.method === "PATCH")).secret).toBeUndefined();
    await user.click(await screen.findByRole("button", { name: "Editar correo-principal" }));
    const again = await screen.findByRole("region", { name: "Editar correo-principal" });
    await user.type(within(again).getByLabelText(/Contraseña \(solo escritura\)/), "nueva");
    await user.click(within(again).getByRole("button", { name: "Guardar proveedor" }));
    await waitFor(() => {
      expect(calls.filter((c) => c.method === "PATCH")).toHaveLength(2);
    });
    expect(body(calls.filter((c) => c.method === "PATCH")[1]).secret).toEqual({
      password: "nueva",
    });
  });

  it("inactiva, prueba el envío y elimina", async () => {
    const user = userEvent.setup();
    const { calls } = mount("/providers", (c) => {
      if (c.method === "PATCH") return { status: 200, body: { ...provider, status: "disabled" } };
      if (c.path.endsWith("/test"))
        return { status: 200, body: { delivered: false, errorCode: "TIMEOUT" } };
      if (c.method === "DELETE") return { status: 204 };
      return list(c);
    });
    await user.click(
      await screen.findByRole("button", { name: "Inactivar proveedor correo-principal" }),
    );
    await waitFor(() => {
      expect(calls.find((c) => c.path.endsWith("/status"))?.body).toEqual({ status: "disabled" });
    });
    await user.click(await screen.findByRole("button", { name: "Probar correo-principal" }));
    await user.type(screen.getByLabelText("Correo de destino"), "dest@example.com");
    await user.click(screen.getByRole("button", { name: "Enviar prueba" }));
    expect(await screen.findByText("No se pudo entregar (TIMEOUT).")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Eliminar proveedor correo-principal" }));
    await user.click(screen.getByRole("button", { name: "Confirmar" }));
    await waitFor(() => {
      expect(calls.some((c) => c.method === "DELETE")).toBe(true);
    });
  });

  it("incluir eliminados muestra lo borrado sin acciones de edición", async () => {
    const user = userEvent.setup();
    const { calls } = mount("/providers", list);
    await screen.findByText("correo-principal", { selector: "td" });
    await user.click(screen.getByLabelText("Incluir eliminados"));
    expect(await screen.findByText("viejo")).toBeInTheDocument();
    expect(screen.getByText("eliminado")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Editar viejo" })).not.toBeInTheDocument();
    expect(calls.some((c) => c.path.includes("includeDeleted=true"))).toBe(true);
  });
});

describe("master keys", () => {
  const keys = [
    {
      version: 2,
      state: "active",
      kcv: "aaaaaa",
      provider: "db",
      activatedAt: "2026-02-01T00:00:00Z",
      retiredAt: null,
    },
    {
      version: 1,
      state: "verify_only",
      kcv: "bbbbbb",
      provider: "db",
      activatedAt: "2026-01-01T00:00:00Z",
      retiredAt: null,
    },
  ];
  const handler = (c: Call): Reply | undefined => {
    if (c.method === "GET") return { status: 200, body: { items: keys } };
    if (c.method === "POST" && c.path === "/v1/admin/master-keys")
      return {
        status: 202,
        body: { status: "pending", requestId: "r-1", version: 3, kcv: "cccccc" },
      };
    if (c.path === "/v1/admin/master-keys/1/retire")
      return {
        status: 202,
        body: { status: "pending", requestId: "r-2", version: 1, kcv: "bbbbbb" },
      };
    if (c.path === "/v1/admin/master-keys/verify")
      return {
        status: 200,
        body: {
          items: [
            { version: 2, state: "active", kcv: "aaaaaa", ok: true },
            { version: 1, state: "verify_only", kcv: "bbbbbb", ok: false },
          ],
        },
      };
    return undefined;
  };

  it("rota: queda pendiente con el KCV para contrastar, sin material de clave", async () => {
    const user = userEvent.setup();
    const { calls } = mount("/master-keys", handler);
    await user.click(await screen.findByRole("button", { name: "Rotar master key" }));
    await user.click(screen.getByRole("button", { name: "Sí, rotar" }));
    expect(await screen.findByText(/pendiente de aprobación.*KCV cccccc/)).toBeInTheDocument();
    expect(calls.some((c) => c.method === "POST" && c.path === "/v1/admin/master-keys")).toBe(true);
    expect(document.body.textContent).not.toMatch(/wrapped|root/i);
  });

  it("solo ofrece retirar una versión verify_only y queda pendiente", async () => {
    const user = userEvent.setup();
    mount("/master-keys", handler);
    await screen.findByText("bbbbbb");
    expect(screen.getAllByRole("button", { name: /Retirar versión/ })).toHaveLength(1);
    await user.click(screen.getByRole("button", { name: "Retirar versión 1" }));
    await user.click(screen.getByRole("button", { name: "Sí, retirar" }));
    expect(await screen.findByText(/pendiente de aprobación/)).toBeInTheDocument();
  });

  it("verifica: muestra el veredicto por versión", async () => {
    const user = userEvent.setup();
    mount("/master-keys", handler);
    await user.click(await screen.findByRole("button", { name: "Verificar master keys" }));
    const table = await screen.findByRole("table", { name: "Verificación de master keys" });
    expect(within(table).getByText("correcta")).toBeInTheDocument();
    expect(within(table).getByText("FALLÓ")).toBeInTheDocument();
  });

  it("con solo lectura no ofrece rotar, retirar ni verificar", async () => {
    mount("/master-keys", handler, { permissions: ["master-keys:read"] });
    await screen.findByText("bbbbbb");
    expect(
      screen.queryByRole("button", { name: /Rotar|Retirar|Verificar/ }),
    ).not.toBeInTheDocument();
  });
});

describe("auditoría unificada", () => {
  const event = {
    seq: 7,
    at: "2026-01-01T00:00:00Z",
    actor: "user:u1",
    action: "admin.users.create",
    resource: "user:u9",
    outcome: "success",
    reason: "",
    hash: "h".repeat(64),
    code: "USER_CREATED",
    name: "Usuario creado",
    description: "Se creó un usuario.",
    traceId: "a".repeat(32),
    dataChanges: [
      {
        seq: 3,
        table: "app_user",
        recordId: "u9",
        operation: "insert",
        version: 1,
        changedColumns: ["email"],
        actor: "user:u1",
      },
    ],
  };

  it("filtra por código, actor, rango y traza, e incluye los cambios de datos", async () => {
    const user = userEvent.setup();
    const { calls } = mount("/audit", (c) =>
      c.method === "GET" && c.path.startsWith(`${T}/audit`)
        ? { status: 200, body: { items: [event], nextBefore: null } }
        : undefined,
    );
    expect(await screen.findByText("USER_CREATED")).toBeInTheDocument();
    expect(screen.getByText("Usuario creado")).toBeInTheDocument();
    await user.type(screen.getByLabelText("Código"), "user_created");
    await user.type(screen.getByLabelText("Actor"), "user:u1");
    await user.type(screen.getByLabelText("Traza (trace id)"), "a".repeat(32));
    await user.type(screen.getByLabelText("Desde"), "2026-01-01T00:00");
    await user.selectOptions(screen.getByLabelText("Idioma de los textos"), "en");
    await user.click(screen.getByLabelText("Incluir cambios de datos"));
    await user.click(screen.getByRole("button", { name: "Filtrar" }));
    await waitFor(() => {
      const q = new URL(
        calls.filter((c) => c.path.startsWith(`${T}/audit`)).at(-1)?.path ?? "",
        "http://x",
      ).searchParams;
      expect(q.get("code")).toBe("USER_CREATED");
      expect(q.get("actor")).toBe("user:u1");
      expect(q.get("traceId")).toBe("a".repeat(32));
      expect(q.get("lang")).toBe("en");
      expect(q.get("includeData")).toBe("true");
      expect(q.get("from")).toMatch(/^2026-01-01T/);
    });
    expect(await screen.findByText(/insert app_user v1 \(email\)/)).toBeInTheDocument();
  });

  it("el cambio de datos enlaza al diff de la auditoría de datos", async () => {
    const user = userEvent.setup();
    mount("/audit", (c) => {
      if (c.path.startsWith(`${T}/data-audit`))
        return { status: 200, body: { items: [], nextBefore: null } };
      return c.path.startsWith(`${T}/audit`)
        ? { status: 200, body: { items: [event], nextBefore: null } }
        : undefined;
    });
    await user.click(await screen.findByRole("button", { name: "Ver diff 3" }));
    expect(
      await screen.findByRole("heading", { level: 1, name: "Auditoría de datos" }),
    ).toBeInTheDocument();
    expect(screen.getByLabelText("Tabla")).toHaveValue("app_user");
    expect(screen.getByLabelText("Registro")).toHaveValue("u9");
  });

  it("sin data-audit:read no ofrece incluir cambios de datos", async () => {
    mount("/audit", () => page([]), { permissions: ["audit:read"] });
    await screen.findByLabelText("Código");
    expect(screen.queryByLabelText("Incluir cambios de datos")).not.toBeInTheDocument();
  });
});

describe("auditoría de datos", () => {
  const entry = {
    seq: 11,
    at: "2026-01-01T00:00:00Z",
    table: "role",
    recordId: "r1",
    recordPublicId: "role-1",
    operation: "update",
    version: 2,
    changedColumns: ["description"],
    oldData: { name: "admin", description: "vieja", secret_hash: "[redacted]" },
    newData: { name: "admin", description: "nueva", secret_hash: "[redacted]" },
    actor: "user:u1",
    reason: "ajuste",
    traceId: "b".repeat(32),
    ip: null,
    userAgent: null,
  };

  it("lista y muestra el diff antes/después solo de las columnas cambiadas", async () => {
    const user = userEvent.setup();
    mount("/data-audit", (c) =>
      c.path.startsWith(`${T}/data-audit`)
        ? { status: 200, body: { items: [entry], nextBefore: null } }
        : undefined,
    );
    expect(await screen.findByText("role-1")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Ver diff 11" }));
    const dialog = await screen.findByRole("dialog", { name: /Diff del cambio 11/ });
    expect(dialog).toHaveAttribute("aria-modal", "true");
    await waitFor(() => {
      expect(dialog).toHaveFocus();
    });
    const diff = within(dialog).getByRole("table", { name: "Antes y después" });
    expect(within(diff).getByText("vieja")).toBeInTheDocument();
    expect(within(diff).getByText("nueva")).toBeInTheDocument();
    expect(within(diff).queryByText("name")).not.toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Cerrar diff" }));
    expect(screen.queryByRole("table", { name: "Antes y después" })).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Ver diff 11" })).toHaveFocus();
    await user.click(screen.getByRole("button", { name: "Ver diff 11" }));
    await screen.findByRole("dialog");
    await user.keyboard("{Escape}");
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
  });

  it("en un insert muestra todas las columnas con el antes vacío", async () => {
    const user = userEvent.setup();
    const ins = { ...entry, operation: "insert", changedColumns: [], oldData: null };
    mount("/data-audit", (c) =>
      c.path.startsWith(`${T}/data-audit`)
        ? { status: 200, body: { items: [ins], nextBefore: null } }
        : undefined,
    );
    await user.click(await screen.findByRole("button", { name: "Ver diff 11" }));
    const diff = await screen.findByRole("table", { name: "Antes y después" });
    expect(within(diff).getByText("name")).toBeInTheDocument();
    expect(within(diff).getByText("description")).toBeInTheDocument();
  });

  it("verifica las cadenas: íntegras o rotas", async () => {
    const user = userEvent.setup();
    let ok = true;
    mount("/data-audit", (c) => {
      if (c.path === "/v1/admin/platform/data-audit/verify")
        return {
          status: 200,
          body: ok
            ? { ok: true, auditEvents: 4, dataRows: 9, headSeq: 9, anchorsChecked: 2 }
            : { ok: false, code: "DATA_CHAIN_BROKEN" },
        };
      return page([]);
    });
    await user.click(await screen.findByRole("button", { name: "Verificar auditoría de datos" }));
    expect(await screen.findByRole("status")).toHaveTextContent("9 cambios y 4 eventos");
    ok = false;
    await user.click(screen.getByRole("button", { name: "Verificar auditoría de datos" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("DATA_CHAIN_BROKEN");
  });
});
