// Atributos extensibles en la consola (oleada 22): la pantalla "Atributos" (lista por entidad, alta con
// cuerpo exacto, vista previa, edición sin los campos inmutables, baja y restauración), el formulario
// generado en Personas (alta, edición por PATCH, CSV) y las razones de validación del servidor.
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import { ALL_PERMISSIONS, mount, page, type Call, type Reply } from "./test/harness";

const T = "/v1/admin/tenants/t-demo";
const PERMS = [...ALL_PERMISSIONS, "attributes:*"];

const def = (over: Record<string, unknown> = {}): Record<string, unknown> => ({
  id: "a-1",
  entity: "user",
  key: "department",
  label: { es: "Área", en: "Department", pt: "Área" },
  type: "string",
  required: false,
  defaultValue: null,
  maxLength: 40,
  min: null,
  max: null,
  pattern: null,
  options: [],
  editableBy: "admin",
  pii: false,
  claim: null,
  position: 100,
  deletedAt: null,
  ...over,
});
const LEVEL = def({
  id: "a-2",
  key: "level",
  type: "integer",
  label: { es: "Nivel", en: "Level", pt: "Nível" },
  min: 0,
  max: 9,
  maxLength: null,
  pii: true,
  claim: { name: "level", scope: "org" },
});
const TIER = def({
  id: "a-3",
  key: "tier",
  type: "enum",
  label: { es: "Plan", en: "Plan", pt: "Plano" },
  options: ["free", "pro"],
  maxLength: null,
});
const TAGS = def({
  id: "a-4",
  key: "tags",
  type: "string_list",
  label: { es: "Etiquetas", en: "Tags", pt: "Tags" },
  maxLength: null,
});
const FLAG = def({
  id: "a-5",
  key: "active_flag",
  type: "boolean",
  label: { es: "Activo", en: "Active", pt: "Ativo" },
  maxLength: null,
});
const GONE = def({ id: "a-9", key: "old_field", deletedAt: "2027-01-01T00:00:00Z" });

const defsHandler =
  (...rows: Record<string, unknown>[]) =>
  (c: Call): Reply | undefined =>
    c.method === "GET" && c.path.startsWith(`${T}/attribute-definitions`) ? page(rows) : undefined;

const userRow = (over: Record<string, unknown> = {}): Record<string, unknown> => ({
  id: "u-1",
  email: "ana@example.com",
  displayName: "Ana",
  status: "active",
  emailVerified: true,
  lastLoginAt: null,
  deletedAt: null,
  attributes: { department: "ventas", level: 3, tags: ["a", "b"] },
  ...over,
});

describe("pantalla Atributos", () => {
  it("lista los campos de la entidad con tipo, quién edita, dato personal y claim; lleva su screenId", async () => {
    mount("/attributes", defsHandler(def(), LEVEL), { permissions: PERMS });
    const table = await screen.findByRole("table", {
      name: "Campos de Personas (usuarios) en Demo",
    });
    expect(document.querySelector("[data-gd-screen='admin-attributes']")).not.toBeNull();
    const row = (await within(table).findByText("level")).closest("tr");
    if (row === null) throw new Error("sin fila");
    expect(within(row).getByText("Entero")).toBeInTheDocument();
    expect(within(row).getByText("ext.level (scope org)")).toBeInTheDocument();
    expect(within(row).getByText("Nivel")).toBeInTheDocument();
  });

  it("pide la lista de la entidad elegida", async () => {
    const user = userEvent.setup();
    const { calls } = mount("/attributes", defsHandler(), { permissions: PERMS });
    await screen.findByRole("table", { name: /Campos de Personas/ });
    await user.selectOptions(screen.getByLabelText("Entidad"), "role");
    await waitFor(() => {
      expect(calls.some((c) => c.method === "GET" && c.path.includes("entity=role"))).toBe(true);
    });
  });

  it("crea un campo con el cuerpo exacto y muestra la vista previa mientras se escribe", async () => {
    const user = userEvent.setup();
    const { calls } = mount(
      "/attributes",
      (c) => (c.method === "POST" ? { status: 201, body: def() } : defsHandler()(c)),
      { permissions: PERMS },
    );
    await screen.findByRole("heading", { name: "Nuevo campo", level: 2 });
    expect(screen.getByText(/Completá la clave, el tipo y las etiquetas/)).toBeInTheDocument();
    await user.type(screen.getByLabelText("Clave"), "cost_center");
    await user.type(screen.getByLabelText("Etiqueta (ES)"), "Centro de costo");
    await user.type(screen.getByLabelText("Etiqueta (EN)"), "Cost center");
    await user.type(screen.getByLabelText("Etiqueta (PT)"), "Centro de custo");
    await user.type(screen.getByLabelText("Largo máximo"), "10");
    await user.type(screen.getByLabelText("Patrón (RE2)"), "[[A-Z]+");
    await user.click(screen.getByRole("checkbox", { name: "Es un dato personal" }));
    await user.selectOptions(screen.getByLabelText("Quién lo edita"), "self");
    await user.type(screen.getByLabelText("Nombre del claim (opcional)"), "cc");
    await user.type(screen.getByLabelText("Scope que lo habilita"), "profile");
    const preview = screen.getByRole("heading", { name: "Vista previa" }).parentElement;
    if (preview === null) throw new Error("sin vista previa");
    expect(within(preview).getByLabelText("Centro de costo")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Guardar campo" }));
    await waitFor(() => {
      expect(calls.some((c) => c.method === "POST")).toBe(true);
    });
    const post = calls.find((c) => c.method === "POST");
    expect(post?.path).toBe(`${T}/attribute-definitions`);
    expect(post?.body).toEqual({
      entity: "user",
      key: "cost_center",
      type: "string",
      label: { es: "Centro de costo", en: "Cost center", pt: "Centro de custo" },
      required: false,
      editableBy: "self",
      pii: true,
      maxLength: 10,
      pattern: "[A-Z]+",
      claim: { name: "cc", scope: "profile" },
    });
    expect(await screen.findByText("Campo creado.")).toBeInTheDocument();
  });

  it("muestra las etiquetas del usuario como texto, nunca como HTML", async () => {
    mount(
      "/attributes",
      defsHandler(
        def({ label: { es: "<img src=x onerror=alert(1)>", en: "x", pt: "x" }, key: "xss_probe" }),
      ),
      { permissions: PERMS },
    );
    expect(await screen.findByText("<img src=x onerror=alert(1)>")).toBeInTheDocument();
    expect(document.querySelector("img")).toBeNull();
  });

  it("edita sin enviar entidad, clave ni tipo, y manda null para lo que se vacía", async () => {
    const user = userEvent.setup();
    const { calls } = mount(
      "/attributes",
      (c) => (c.method === "PATCH" ? { status: 200, body: def() } : defsHandler(def())(c)),
      { permissions: PERMS },
    );
    await user.click(await screen.findByRole("button", { name: "Editar el campo department" }));
    expect(screen.getByLabelText("Clave")).toBeDisabled();
    expect(screen.getByLabelText("Tipo")).toBeDisabled();
    await user.clear(screen.getByLabelText("Largo máximo"));
    await user.click(screen.getByRole("button", { name: "Guardar campo" }));
    await waitFor(() => {
      expect(calls.some((c) => c.method === "PATCH")).toBe(true);
    });
    const patch = calls.find((c) => c.method === "PATCH");
    expect(patch?.path).toBe(`${T}/attribute-definitions/a-1`);
    expect(patch?.body).toMatchObject({ maxLength: null, claim: null });
    expect(patch?.body).not.toHaveProperty("key");
    expect(patch?.body).not.toHaveProperty("type");
    expect(patch?.body).not.toHaveProperty("entity");
  });

  it("borra con confirmación y restaura un campo borrado", async () => {
    const user = userEvent.setup();
    const { calls } = mount(
      "/attributes",
      (c) =>
        c.method === "DELETE"
          ? { status: 204 }
          : c.method === "POST"
            ? { status: 200, body: def() }
            : defsHandler(def(), GONE)(c),
      { permissions: PERMS },
    );
    await user.click(await screen.findByRole("button", { name: "Eliminar el campo department" }));
    await user.click(screen.getByRole("button", { name: "Confirmar" }));
    await waitFor(() => {
      expect(calls.some((c) => c.method === "DELETE")).toBe(true);
    });
    expect(calls.find((c) => c.method === "DELETE")?.path).toBe(`${T}/attribute-definitions/a-1`);
    await user.click(await screen.findByRole("button", { name: "Restaurar el campo old_field" }));
    await waitFor(() => {
      expect(calls.some((c) => c.method === "POST" && c.path.endsWith("/a-9/restore"))).toBe(true);
    });
  });

  it("solo lectura: sin attributes:write no hay formulario ni acciones", async () => {
    mount("/attributes", defsHandler(def()), {
      permissions: [...ALL_PERMISSIONS, "attributes:read"],
    });
    await screen.findByRole("table", { name: /Campos de/ });
    expect(screen.queryByRole("heading", { name: "Nuevo campo" })).toBeNull();
    expect(screen.queryByRole("button", { name: /Editar el campo/ })).toBeNull();
  });

  it("sin attributes:read la pantalla no está en el menú", async () => {
    mount("/", () => undefined, { permissions: ALL_PERMISSIONS });
    await screen.findByRole("navigation");
    expect(screen.queryByRole("link", { name: "Atributos" })).toBeNull();
  });
});

describe("atributos dentro de Personas", () => {
  const handler = (c: Call): Reply | undefined => {
    if (c.path.startsWith(`${T}/attribute-definitions`))
      return defsHandler(def(), LEVEL, TIER, TAGS, FLAG)(c);
    if (c.method === "GET" && c.path.startsWith(`${T}/users`)) return page([userRow()]);
    if (c.method === "GET" && c.path.startsWith(`${T}/roles`)) return page([]);
    if (c.method === "POST" && c.path === `${T}/users`) return { status: 201, body: userRow() };
    if (c.method === "PATCH" && c.path === `${T}/users/u-1`) {
      return {
        status: 200,
        body: userRow({ attributes: { department: "compras", tags: ["a", "b"] } }),
      };
    }
    return undefined;
  };

  it("el alta pide los campos del esquema y manda solo los completados, tipados", async () => {
    const user = userEvent.setup();
    const { calls } = mount("/users", handler, { permissions: PERMS });
    await screen.findByRole("heading", { name: "Nueva persona", level: 2 }).catch(() => undefined);
    const form = (await screen.findAllByLabelText("Área"))[0]?.closest("form");
    if (form === undefined || form === null) throw new Error("sin formulario");
    const scope = within(form);
    await user.type(scope.getByLabelText("Correo electrónico"), "nuevo@example.com");
    await user.type(scope.getByLabelText("Área"), "ventas");
    await user.type(scope.getByLabelText(/Nivel/), "4");
    await user.selectOptions(scope.getByLabelText("Plan"), "pro");
    await user.type(scope.getByLabelText(/Etiquetas/), "a{enter}b");
    await user.selectOptions(scope.getByLabelText("Activo"), "true");
    await user.click(scope.getByRole("button", { name: /Crear/ }));
    await waitFor(() => {
      expect(calls.some((c) => c.method === "POST" && c.path === `${T}/users`)).toBe(true);
    });
    const post = calls.find((c) => c.method === "POST" && c.path === `${T}/users`);
    expect(post?.body).toEqual({
      email: "nuevo@example.com",
      attributes: {
        department: "ventas",
        level: 4,
        tier: "pro",
        tags: ["a", "b"],
        active_flag: true,
      },
    });
  });

  it("el panel de la persona edita por PATCH solo lo que cambió y deja null lo vaciado", async () => {
    const user = userEvent.setup();
    const { calls } = mount("/users", handler, { permissions: PERMS });
    await user.click(await screen.findByRole("button", { name: /Gestionar ana@example.com/ }));
    const panel = (
      await screen.findByRole("heading", { name: "Atributos de ana@example.com" })
    ).closest("section");
    if (panel === null) throw new Error("sin panel");
    const scope = within(panel);
    expect(scope.getByLabelText("Área")).toHaveValue("ventas");
    expect(scope.getByLabelText(/Nivel/)).toHaveValue(3);
    await user.clear(scope.getByLabelText("Área"));
    await user.type(scope.getByLabelText("Área"), "compras");
    await user.clear(scope.getByLabelText(/Nivel/));
    await user.click(scope.getByRole("button", { name: "Guardar atributos" }));
    await waitFor(() => {
      expect(calls.some((c) => c.method === "PATCH")).toBe(true);
    });
    expect(calls.find((c) => c.method === "PATCH")?.body).toEqual({
      attributes: { department: "compras", level: null },
    });
    expect(await screen.findByText("Atributos guardados.")).toBeInTheDocument();
  });

  it("traduce las razones de validación por campo del servidor", async () => {
    const user = userEvent.setup();
    mount(
      "/users",
      (c) =>
        c.method === "PATCH"
          ? {
              status: 422,
              body: {
                code: "ATTRIBUTES_INVALID",
                reasons: ["department.maxLength", "zzz.unknown", "attributes.tooLarge"],
              },
            }
          : handler(c),
      { permissions: PERMS },
    );
    await user.click(await screen.findByRole("button", { name: /Gestionar ana@example.com/ }));
    const panel = (
      await screen.findByRole("heading", { name: "Atributos de ana@example.com" })
    ).closest("section");
    if (panel === null) throw new Error("sin panel");
    await user.type(within(panel).getByLabelText("Área"), "x");
    await user.click(within(panel).getByRole("button", { name: "Guardar atributos" }));
    expect(
      await screen.findByText(
        /«department» es más largo que lo permitido; el atributo «zzz» no está declarado; los atributos superan el tope de 4 KiB/,
      ),
    ).toBeInTheDocument();
  });

  it("sin attributes:read no se piden definiciones y el formulario queda como siempre", async () => {
    const { calls } = mount("/users", handler, { permissions: ALL_PERMISSIONS });
    await screen.findByRole("table", { name: /Personas|Usuarios/ }).catch(() => undefined);
    expect(calls.some((c) => c.path.includes("attribute-definitions"))).toBe(false);
  });

  it("el CSV de importación acepta attr.<clave> y manda las filas tipadas", async () => {
    const user = userEvent.setup();
    const { calls } = mount(
      "/users",
      (c) =>
        c.method === "POST" && c.path === `${T}/users/import`
          ? { status: 200, body: { created: 1, skipped: 0, rejected: [], dryRun: true } }
          : handler(c),
      { permissions: [...PERMS, "users:import"] },
    );
    const input = await screen.findByLabelText("Archivo (JSON o CSV)");
    await user.upload(
      input,
      new File(["email,attr.department,attr.level\nnueva@example.com,ventas,4\n"], "u.csv", {
        type: "text/csv",
      }),
    );
    await user.click(screen.getByRole("button", { name: "Importar" }));
    await waitFor(() => {
      expect(calls.some((c) => c.path === `${T}/users/import`)).toBe(true);
    });
    expect(calls.find((c) => c.path === `${T}/users/import`)?.body).toEqual({
      users: [
        {
          username: "nueva@example.com",
          email: "nueva@example.com",
          attributes: { department: "ventas", level: 4 },
        },
      ],
      dryRun: true,
    });
  });

  it("un CSV con un encabezado no declarado se rechaza sin llamar al servidor", async () => {
    const user = userEvent.setup();
    const { calls } = mount("/users", handler, { permissions: [...PERMS, "users:import"] });
    const input = await screen.findByLabelText("Archivo (JSON o CSV)");
    await user.upload(
      input,
      new File(["email,attr.nope\na@example.com,x\n"], "u.csv", { type: "text/csv" }),
    );
    await user.click(screen.getByRole("button", { name: "Importar" }));
    expect(await screen.findByText(/El CSV no sirve \(header.unknown/)).toBeInTheDocument();
    expect(calls.some((c) => c.path === `${T}/users/import`)).toBe(false);
  });
});
