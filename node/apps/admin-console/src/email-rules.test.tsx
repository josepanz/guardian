// Pantalla de reglas de email (oleada 15a): listado con filtros, alta, detalle con reglas (insignia
// "sin efecto"), suspender, cambio de modo con conservación del resultado, probar un email con traza y
// regla borrador, importar con vista previa (todo o nada) y exportar CSV. Se ejercita el mismo código de
// producción con un fetch falso y se verifica el cuerpo exacto de cada llamada.
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { mount, page, type Call, type Reply } from "./test/harness";

const T = "/v1/admin/tenants/t-demo";
const RS = `${T}/email-rulesets`;

const ruleset = (over: Record<string, unknown> = {}): Record<string, unknown> => ({
  id: "rs-1",
  code: "alta-usuarios",
  name: "Alta de usuarios",
  description: "Quién puede registrarse",
  mode: "allowlist",
  aliasPolicy: "allow",
  ownerClients: [],
  status: "active",
  version: 4,
  ruleCount: 2,
  activeRuleCount: 2,
  deletedAt: null,
  createdAt: "2026-01-01T00:00:00Z",
  updatedAt: "2026-01-02T00:00:00Z",
  ineffective: [],
  ...over,
});

const rule = (over: Record<string, unknown> = {}): Record<string, unknown> => ({
  id: "r-1",
  target: "domain",
  operator: "equals",
  pattern: "example.com",
  caseSensitive: false,
  matchSubdomains: false,
  effect: "allow",
  priority: 10,
  validFrom: null,
  validUntil: null,
  active: true,
  description: null,
  reason: null,
  status: "active",
  noEffect: null,
  deletedAt: null,
  ...over,
});

const createUrl = vi.fn(() => "blob:x");
beforeEach(() => {
  createUrl.mockClear();
  Object.defineProperty(URL, "createObjectURL", { value: createUrl, configurable: true });
  Object.defineProperty(URL, "revokeObjectURL", { value: vi.fn(), configurable: true });
});

function detailHandler(extra: (c: Call) => Reply | undefined = () => undefined) {
  return (c: Call): Reply | undefined => {
    const own = extra(c);
    if (own !== undefined) return own;
    if (c.method === "GET" && c.path.startsWith(`${RS}/alta-usuarios/rules/export`)) {
      return { status: 200, body: "target,operator,pattern,effect\r\n" };
    }
    if (c.method === "GET" && c.path.startsWith(`${RS}/alta-usuarios/rules`)) {
      return page([
        rule(),
        rule({
          id: "r-2",
          pattern: "mail.example.com",
          priority: 20,
          noEffect: { reason: "shadowed", shadowedBy: "r-1" },
        }),
      ]);
    }
    if (c.method === "GET" && c.path === `${RS}/alta-usuarios`) {
      return {
        status: 200,
        body: ruleset({ ineffective: [{ ruleId: "r-2", reason: "shadowed", shadowedBy: "r-1" }] }),
      };
    }
    if (c.method === "GET" && c.path.startsWith(RS)) return page([ruleset()]);
    return { status: 200, body: {} };
  };
}

async function openDetail(handler: (c: Call) => Reply | undefined) {
  const user = userEvent.setup();
  const mounted = mount("/email-rules", detailHandler(handler));
  await user.click(await screen.findByRole("button", { name: "Abrir alta-usuarios" }));
  await screen
    .findByText(/Ruleset Alta de usuarios \(alta-usuarios\)/, undefined, { timeout: 3000 })
    .catch(() => undefined);
  return { user, ...mounted };
}

describe("reglas de email: listado", () => {
  it("lista rulesets y la pantalla lleva su screenId", async () => {
    mount("/email-rules", (c) =>
      c.method === "GET"
        ? page([
            ruleset(),
            ruleset({
              id: "rs-2",
              code: "otro",
              name: "Otro",
              mode: "denylist",
              status: "suspended",
            }),
          ])
        : undefined,
    );
    expect(await screen.findByRole("cell", { name: "alta-usuarios" })).toBeInTheDocument();
    expect(screen.getAllByText("2 de 2 activas", { exact: false })).toHaveLength(2);
    expect(
      screen.getByRole("cell", { name: "Lista de bloqueados (denylist)" }),
    ).toBeInTheDocument();
    expect(screen.getByRole("cell", { name: "suspendido" })).toBeInTheDocument();
    expect(document.querySelector("[data-gd-screen='admin-email-rules']")).not.toBeNull();
  });

  it("los filtros viajan como query y el alta envía el cuerpo exacto", async () => {
    const user = userEvent.setup();
    const { calls } = mount("/email-rules", (c) =>
      c.method === "GET" ? page([]) : { status: 201, body: ruleset() },
    );
    await user.type(await screen.findByLabelText("Buscar por código o nombre"), "alta");
    await user.selectOptions(screen.getByLabelText("Estado"), "suspended");
    await waitFor(() => {
      expect(calls.some((c) => c.path === `${RS}?q=alta&status=suspended`)).toBe(true);
    });
    await user.type(screen.getByLabelText("Código (slug)"), "alta-usuarios");
    await user.type(
      screen.getByLabelText("Nombre", { selector: "input[name='name']" }),
      "Alta de usuarios",
    );
    await user.selectOptions(
      screen.getByLabelText("Modo", { selector: "select[name='mode']" }),
      "denylist",
    );
    await user.click(screen.getByRole("button", { name: "Crear ruleset" }));
    await waitFor(() => {
      expect(calls.find((c) => c.method === "POST")?.body).toEqual({
        code: "alta-usuarios",
        name: "Alta de usuarios",
        mode: "denylist",
        aliasPolicy: "allow",
      });
    });
  });

  it("sin email-rules:write no hay formulario de alta", async () => {
    mount("/email-rules", (c) => (c.method === "GET" ? page([ruleset()]) : undefined), {
      permissions: ["email-rules:read"],
    });
    await screen.findByRole("cell", { name: "alta-usuarios" });
    expect(screen.queryByRole("button", { name: "Crear ruleset" })).not.toBeInTheDocument();
  });
});

describe("reglas de email: detalle", () => {
  it("muestra las reglas con la insignia 'sin efecto' y el resumen", async () => {
    await openDetail(() => undefined);
    expect(await screen.findByText("mail.example.com")).toBeInTheDocument();
    expect(screen.getByText(/\[sin efecto\]/)).toBeInTheDocument();
    expect(screen.getByTestId("ineffective-summary")).toHaveTextContent(
      "1 reglas no cambian ninguna decisión",
    );
    expect(
      screen.getByText(/Modo Lista de permitidos \(allowlist\) · versión 4 · activo/),
    ).toBeInTheDocument();
  });

  it("suspender envía status=suspended", async () => {
    const { user, calls } = await openDetail(() => undefined);
    await user.click(await screen.findByRole("button", { name: "Suspender" }));
    await waitFor(() => {
      expect(calls.find((c) => c.method === "PATCH")?.body).toEqual({ status: "suspended" });
    });
  });

  it("cambiar de modo conservando el resultado envía invertEffects", async () => {
    const { user, calls } = await openDetail(() => undefined);
    await user.click(await screen.findByRole("button", { name: "Cambiar modo" }));
    expect(screen.getByLabelText("Conservar el resultado actual")).toBeChecked();
    await user.click(screen.getByRole("button", { name: "Aplicar cambio de modo" }));
    await waitFor(() => {
      expect(calls.find((c) => c.method === "PATCH")?.body).toEqual({
        mode: "denylist",
        invertEffects: true,
      });
    });
  });

  it("crea una regla con el cuerpo exacto y valida el patrón con el servidor", async () => {
    const { user, calls } = await openDetail((c) =>
      c.path === `${RS}/validate-pattern`
        ? {
            status: 200,
            body: {
              valid: true,
              problems: [],
              normalized: {
                target: "domain",
                operator: "equals",
                pattern: "xn--bcher-kva.example",
              },
            },
          }
        : undefined,
    );
    await screen.findByText("mail.example.com");
    await user.type(
      screen.getByLabelText("Patrón", { selector: "input[name='pattern']" }),
      "Bücher.example",
    );
    await user.click(screen.getByRole("button", { name: "Validar patrón" }));
    expect(
      await screen.findByText("Patrón válido. Se guardará como: xn--bcher-kva.example"),
    ).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Crear regla" }));
    await waitFor(() => {
      expect(calls.find((c) => c.method === "POST" && c.path.endsWith("/rules"))?.body).toEqual({
        target: "domain",
        operator: "equals",
        pattern: "Bücher.example",
        effect: "allow",
        caseSensitive: false,
        matchSubdomains: false,
        validFrom: null,
        validUntil: null,
        active: true,
        description: null,
        reason: null,
      });
    });
  });

  it("desactivar y borrar una regla", async () => {
    const { user, calls } = await openDetail(() => undefined);
    await user.click(await screen.findByRole("button", { name: "Desactivar regla example.com" }));
    await waitFor(() => {
      expect(calls.find((c) => c.method === "PATCH")?.path).toBe(`${RS}/alta-usuarios/rules/r-1`);
    });
    expect(calls.find((c) => c.method === "PATCH")?.body).toEqual({ active: false });
    await user.click(screen.getByRole("button", { name: "Eliminar regla example.com" }));
    await user.click(screen.getByRole("button", { name: "Confirmar" }));
    await waitFor(() => {
      expect(
        calls.some((c) => c.method === "DELETE" && c.path === `${RS}/alta-usuarios/rules/r-1`),
      ).toBe(true);
    });
  });

  it("eliminar el ruleset vuelve a la lista y el aviso sigue visible", async () => {
    const { user, calls } = await openDetail((c) =>
      c.method === "DELETE" && c.path === `${RS}/alta-usuarios` ? { status: 204 } : undefined,
    );
    await user.click(await screen.findByRole("button", { name: "Eliminar ruleset alta-usuarios" }));
    await user.click(screen.getByRole("button", { name: "Confirmar" }));
    await waitFor(() => {
      expect(calls.some((c) => c.method === "DELETE" && c.path === `${RS}/alta-usuarios`)).toBe(
        true,
      );
    });
    expect(await screen.findByRole("status")).toHaveTextContent("Ruleset eliminado.");
    expect(await screen.findByRole("button", { name: "Abrir alta-usuarios" })).toBeInTheDocument();
  });

  it("probar un email muestra decisión, motivo, regla y traza; con borrador lo envía", async () => {
    const { user, calls } = await openDetail((c) =>
      c.path === `${RS}/alta-usuarios/test`
        ? {
            status: 200,
            body: {
              decision: "deny",
              reason: "rule",
              ruleId: "draft",
              version: 4,
              normalizedEmail: "ana@example.com",
              suspended: false,
              draft: true,
              trace: [
                { ruleId: "draft", priority: 100, effect: "deny", status: "matched" },
                { ruleId: "r-1", priority: 10, effect: "allow", status: "not_reached" },
              ],
            },
          }
        : undefined,
    );
    await screen.findByText("mail.example.com");
    await user.type(
      screen.getByLabelText("Patrón", { selector: "input[name='pattern']" }),
      "ana@example.com",
    );
    await user.type(screen.getByLabelText("Email a probar"), "Ana@Example.com");
    await user.click(
      screen.getByLabelText("Incluir la regla del formulario como borrador (sin guardarla)"),
    );
    await user.click(screen.getByRole("button", { name: "Probar" }));
    const result = await screen.findByTestId("test-result");
    expect(within(result).getByText("bloqueado")).toBeInTheDocument();
    expect(within(result).getAllByText("la regla borrador").length).toBeGreaterThan(0);
    expect(within(result).getByText("ana@example.com")).toBeInTheDocument();
    expect(within(result).getByText("coincide: decide")).toBeInTheDocument();
    expect(within(result).getByText("no se evalúa (ya se decidió)")).toBeInTheDocument();
    const body = calls.find((c) => c.path.endsWith("/test"))?.body as Record<string, unknown>;
    expect(body.email).toBe("Ana@Example.com");
    expect(body.draftRule).toMatchObject({
      target: "domain",
      pattern: "ana@example.com",
      effect: "allow",
    });
  });

  it("importar: vista previa con errores bloquea aplicar; sin errores aplica con dryRun=false", async () => {
    let errors = 1;
    const { user, calls } = await openDetail((c) =>
      c.path.endsWith("/rules/import")
        ? {
            status: 200,
            body: {
              dryRun: (c.body as { dryRun: boolean }).dryRun,
              applied: !(c.body as { dryRun: boolean }).dryRun,
              total: 3,
              toCreate: 2 - errors,
              duplicates: 1,
              errorCount: errors,
              preview: [
                { line: 2, status: "create", pattern: "example.org", problems: [] },
                { line: 3, status: "duplicate", pattern: "example.com", problems: [] },
                ...(errors > 0
                  ? [{ line: 4, status: "error", pattern: null, problems: ["pattern"] }]
                  : []),
              ],
            },
          }
        : undefined,
    );
    await screen.findByText("mail.example.com");
    const csv = screen.getByLabelText("Contenido CSV");
    await user.click(csv);
    await user.paste("target,operator,pattern,effect\ndomain,equals,example.org,allow");
    await user.click(screen.getByRole("button", { name: "Vista previa" }));
    const preview = await screen.findByTestId("import-preview");
    expect(
      within(preview).getByText(/3 filas: 1 a crear, 1 duplicadas \(se omiten\), 1 con errores/),
    ).toBeInTheDocument();
    expect(within(preview).getByText("patrón")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Aplicar importación" })).toBeDisabled();
    errors = 0;
    await user.click(screen.getByRole("button", { name: "Vista previa" }));
    await waitFor(() => {
      expect(screen.getByRole("button", { name: "Aplicar importación" })).toBeEnabled();
    });
    await user.click(screen.getByRole("button", { name: "Aplicar importación" }));
    await waitFor(() => {
      expect(calls.filter((c) => c.path.endsWith("/rules/import")).at(-1)?.body).toEqual({
        csv: "target,operator,pattern,effect\ndomain,equals,example.org,allow",
        dryRun: false,
      });
    });
  });

  it("exportar pide el CSV y lo descarga", async () => {
    const { user, calls } = await openDetail(() => undefined);
    await user.click(await screen.findByRole("button", { name: "Exportar CSV" }));
    await waitFor(() => {
      expect(calls.some((c) => c.path === `${RS}/alta-usuarios/rules/export`)).toBe(true);
    });
    expect(createUrl).toHaveBeenCalled();
  });

  it("copiar envía código, nombre y modo", async () => {
    const { user, calls } = await openDetail(() => undefined);
    await screen.findByText("mail.example.com");
    await user.type(
      screen.getByLabelText("Código (slug)", { selector: "input[name='copyCode']" }),
      "copia",
    );
    await user.type(
      screen.getByLabelText("Nombre", { selector: "input[name='copyName']" }),
      "Copia",
    );
    await user.click(screen.getByRole("button", { name: "Copiar" }));
    await waitFor(() => {
      expect(calls.find((c) => c.path.endsWith("/copy"))?.body).toEqual({
        code: "copia",
        name: "Copia",
        mode: "allowlist",
      });
    });
  });
});

const apiClientRow = (clientId: string, name: string): Record<string, unknown> => ({
  id: `id-${clientId}`,
  clientId,
  name,
  consumerId: "c-1",
  profile: null,
  allowedAuthModes: ["basic"],
  scopes: ["email-rules:evaluate"],
  allowedIps: [],
  rateLimitPerMinute: 60,
  burst: 10,
  expiresAt: null,
  status: "active",
  statusReason: null,
  lastUsedAt: null,
  deletedAt: null,
});
const withClients = (c: Call): Reply | undefined =>
  c.method === "GET" && c.path.startsWith(`${T}/api-clients`)
    ? page([apiClientRow("sistema-a", "Sistema A"), apiClientRow("sistema-b", "Sistema B")])
    : undefined;

describe("reglas de email: alias, motivo y dueños (oleada 16a)", () => {
  it("el alta permite elegir la política de alias (deny) y la envía", async () => {
    const user = userEvent.setup();
    const { calls } = mount("/email-rules", (c) =>
      c.method === "GET" ? page([]) : { status: 201, body: ruleset() },
    );
    await user.type(await screen.findByLabelText("Código (slug)"), "altas");
    await user.type(screen.getByLabelText("Nombre", { selector: "input[name='name']" }), "Altas");
    await user.selectOptions(screen.getByLabelText("Política de alias (usuario+etiqueta)"), "deny");
    await user.click(screen.getByRole("button", { name: "Crear ruleset" }));
    await waitFor(() => {
      expect(calls.find((c) => c.method === "POST")?.body).toEqual({
        code: "altas",
        name: "Altas",
        mode: "allowlist",
        aliasPolicy: "deny",
      });
    });
  });

  it("el detalle cambia la política de alias con un PATCH exacto", async () => {
    const { user, calls } = await openDetail(withClients);
    await screen.findByText("mail.example.com");
    expect(screen.getByText("Política de alias: Permitir alias")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Guardar política de alias" })).toBeDisabled();
    await user.selectOptions(screen.getByLabelText("Política de alias (usuario+etiqueta)"), "deny");
    await user.click(screen.getByRole("button", { name: "Guardar política de alias" }));
    await waitFor(() => {
      expect(calls.find((c) => c.method === "PATCH")?.body).toEqual({ aliasPolicy: "deny" });
    });
    // El detalle se recarga y remonta el panel: el aviso tiene que seguir a la vista.
    expect(await screen.findByText("Política de alias guardada.")).toBeInTheDocument();
  });

  it("dueños: multi-selección de API Clients y envío de la lista; conserva los guardados que no están en la lista", async () => {
    const { user, calls } = await openDetail((c) => {
      if (c.method === "GET" && c.path === `${RS}/alta-usuarios`) {
        return { status: 200, body: ruleset({ ownerClients: ["viejo-cliente"] }) };
      }
      return withClients(c);
    });
    await screen.findByText("mail.example.com");
    expect(await screen.findByLabelText("Sistema A (sistema-a)")).not.toBeChecked();
    expect(screen.getByLabelText("viejo-cliente (no disponible en la lista)")).toBeChecked();
    await user.click(screen.getByLabelText("Sistema A (sistema-a)"));
    await user.click(screen.getByRole("button", { name: "Guardar dueños" }));
    await waitFor(() => {
      expect(calls.find((c) => c.method === "PATCH")?.body).toEqual({
        ownerClients: ["viejo-cliente", "sistema-a"],
      });
    });
  });

  it("sin dueños se explica que cualquier cliente con el scope puede evaluar; sin write no hay botones", async () => {
    const user = userEvent.setup();
    mount("/email-rules", detailHandler(withClients), { permissions: ["email-rules:read"] });
    await user.click(await screen.findByRole("button", { name: "Abrir alta-usuarios" }));
    expect(
      await screen.findByText(/Sin dueños: cualquier cliente del tenant con el scope/),
    ).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Guardar dueños" })).not.toBeInTheDocument();
    expect(
      screen.queryByRole("button", { name: "Guardar política de alias" }),
    ).not.toBeInTheDocument();
  });

  it("el motivo de la regla se edita, se envía y se muestra en la tabla", async () => {
    const { user, calls } = await openDetail((c) =>
      c.method === "GET" &&
      c.path.startsWith(`${RS}/alta-usuarios/rules`) &&
      !c.path.includes("export")
        ? page([rule({ reason: "Convenio con el cliente" })])
        : withClients(c),
    );
    expect(await screen.findByText("Convenio con el cliente")).toBeInTheDocument();
    await user.type(
      screen.getByLabelText("Patrón", { selector: "input[name='pattern']" }),
      "example.org",
    );
    await user.type(screen.getByLabelText("Motivo (por qué existe la regla)"), "  Partner nuevo ");
    await user.click(screen.getByRole("button", { name: "Crear regla" }));
    await waitFor(() => {
      expect(
        calls.find((c) => c.method === "POST" && c.path.endsWith("/rules"))?.body,
      ).toMatchObject({ pattern: "example.org", reason: "Partner nuevo" });
    });
  });

  it("probar muestra quién decidió, la forma canónica y el motivo de cada regla en la traza", async () => {
    const { user } = await openDetail((c) =>
      c.path === `${RS}/alta-usuarios/test`
        ? {
            status: 200,
            body: {
              decision: "deny",
              reason: "alias-not-allowed",
              matchedBy: "alias-policy",
              ruleId: null,
              version: 4,
              normalizedEmail: "ana+x@example.com",
              canonicalEmail: "ana@example.com",
              suspended: false,
              draft: false,
              trace: [],
            },
          }
        : c.path === `${RS}/alta-usuarios/test-con-traza`
          ? undefined
          : withClients(c),
    );
    await screen.findByText("mail.example.com");
    await user.type(screen.getByLabelText("Email a probar"), "ana+x@example.com");
    await user.click(screen.getByRole("button", { name: "Probar" }));
    const result = await screen.findByTestId("test-result");
    expect(
      within(result).getByText("el email lleva alias (+etiqueta) y el ruleset los rechaza"),
    ).toBeInTheDocument();
    expect(within(result).getByText("la política de alias")).toBeInTheDocument();
    expect(within(result).getByText("ana@example.com")).toBeInTheDocument();
  });

  it("la traza incluye la columna de motivo cuando alguna regla lo tiene", async () => {
    const { user } = await openDetail((c) =>
      c.path === `${RS}/alta-usuarios/test`
        ? {
            status: 200,
            body: {
              decision: "allow",
              reason: "rule",
              matchedBy: "rule",
              ruleId: "r-1",
              version: 4,
              normalizedEmail: "a@example.com",
              canonicalEmail: "a@example.com",
              suspended: false,
              draft: false,
              trace: [
                {
                  ruleId: "r-1",
                  priority: 10,
                  effect: "allow",
                  status: "matched",
                  reason: "Convenio vigente",
                },
              ],
            },
          }
        : withClients(c),
    );
    await screen.findByText("mail.example.com");
    await user.type(screen.getByLabelText("Email a probar"), "a@example.com");
    await user.click(screen.getByRole("button", { name: "Probar" }));
    const result = await screen.findByTestId("test-result");
    expect(
      within(result).getByRole("columnheader", { name: "Motivo de la regla" }),
    ).toBeInTheDocument();
    expect(within(result).getByRole("cell", { name: "Convenio vigente" })).toBeInTheDocument();
  });
});

describe("reglas de email: uso en los flujos propios (oleada 16a)", () => {
  const flowsHandler =
    (flows: Record<string, unknown>) =>
    (c: Call): Reply | undefined => {
      if (c.path === `${T}/email-rules-flows`) {
        return c.method === "PUT" ? { status: 200, body: flows } : { status: 200, body: flows };
      }
      return c.method === "GET"
        ? page([ruleset(), ruleset({ id: "rs-2", code: "otro" })])
        : undefined;
    };

  it("carga la configuración y guarda con un PUT exacto (solo los flujos con ruleset)", async () => {
    const user = userEvent.setup();
    const { calls } = mount(
      "/email-rules",
      flowsHandler({ register: { ruleset: "alta-usuarios", mode: "shadow" } }),
    );
    const registerMode = await screen.findByLabelText("Modo del auto-registro");
    await waitFor(() => {
      expect(registerMode).toHaveValue("shadow");
    });
    expect(screen.getByLabelText("Ruleset del auto-registro")).toHaveValue("alta-usuarios");
    expect(screen.getByLabelText("Ruleset del alta por la API de administración")).toHaveValue("");
    await user.selectOptions(registerMode, "enforce");
    await user.selectOptions(
      screen.getByLabelText("Ruleset del alta por la API de administración"),
      "otro",
    );
    await user.selectOptions(
      screen.getByLabelText("Modo del alta por la API de administración"),
      "shadow",
    );
    await user.click(screen.getByRole("button", { name: "Guardar flujos" }));
    await waitFor(() => {
      expect(calls.find((c) => c.method === "PUT")?.body).toEqual({
        register: { ruleset: "alta-usuarios", mode: "enforce" },
        adminCreate: { ruleset: "otro", mode: "shadow" },
      });
    });
    expect(calls.find((c) => c.method === "PUT")?.path).toBe(`${T}/email-rules-flows`);
  });

  it("aclara que no hay flujo de invitaciones y, sin write, no permite guardar", async () => {
    mount("/email-rules", flowsHandler({}), { permissions: ["email-rules:read"] });
    expect(await screen.findByText(/no tiene invitaciones por email/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Guardar flujos" })).not.toBeInTheDocument();
    expect(await screen.findByLabelText("Modo del auto-registro")).toBeDisabled();
  });
});
