// Atributos extensibles en login-ui (oleada 22): el alta pide los campos `editableBy: self` obligatorios,
// "Mi cuenta" los muestra y edita solo si cambiaron, las razones del servidor se traducen por campo y los
// textos del usuario se muestran como texto. Mismo código de producción con `fetch` falso.
import { cleanup, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import { App } from "./App";
import { AccountApi } from "./api/account";
import { GuardianApi } from "./api/client";
import { parseSelfFields, readValues, splitReason, inputName } from "./api/attributes";
import { fakeFetch, type Call, type Handler } from "./test/fakeServer";

afterEach(cleanup);

const FIELDS = [
  {
    key: "pais",
    label: { es: "País", en: "Country", pt: "País" },
    type: "enum",
    required: true,
    options: ["py", "ar"],
    maxLength: null,
    min: null,
    max: null,
  },
  {
    key: "apodo",
    label: { es: "Apodo", en: "Nickname", pt: "Apelido" },
    type: "string",
    required: false,
    options: [],
    maxLength: 12,
    min: null,
    max: null,
  },
  {
    key: "edad",
    label: { es: "Edad", en: "Age", pt: "Idade" },
    type: "integer",
    required: false,
    options: [],
    maxLength: null,
    min: 0,
    max: 130,
  },
  {
    key: "intereses",
    label: { es: "Intereses", en: "Interests", pt: "Interesses" },
    type: "string_list",
    required: false,
    options: [],
    maxLength: null,
    min: null,
    max: null,
  },
];

describe("lectura del formulario", () => {
  const form = (values: Record<string, string>): FormData => {
    const d = new FormData();
    for (const [k, v] of Object.entries(values)) d.set(inputName(k), v);
    return d;
  };
  const fields = parseSelfFields(FIELDS);

  it("alta: solo lo completado, tipado; edición: solo lo que cambió y null para lo vaciado", () => {
    expect(
      readValues(
        fields,
        form({ pais: "py", apodo: " ", edad: "30", intereses: "a\n b" }),
        undefined,
      ),
    ).toEqual({ pais: "py", edad: 30, intereses: ["a", "b"] });
    expect(
      readValues(fields, form({ pais: "py", apodo: "", edad: "31", intereses: "" }), {
        pais: "py",
        apodo: "x",
        edad: 30,
        intereses: ["a"],
      }),
    ).toEqual({ apodo: null, edad: 31, intereses: null });
  });

  it("descarta campos mal formados del servidor y entiende las razones cerradas", () => {
    expect(parseSelfFields([{ key: 1 }, { key: "a", type: "objeto" }, null])).toEqual([]);
    expect(splitReason("apodo.maxLength")).toEqual({ field: "apodo", reason: "maxLength" });
    expect(splitReason("attributes.tooLarge")).toBeUndefined();
    expect(splitReason("<script>")).toBeUndefined();
  });
});

describe("alta con campos extensibles", () => {
  function setup(handler: Handler) {
    const srv = fakeFetch((c) => (c.path.endsWith("/branding") ? { status: 404 } : handler(c)));
    render(
      <App
        api={new GuardianApi(srv.fetch)}
        initial={{ pathname: "/register", search: "?tenant=demo" }}
        go={vi.fn()}
      />,
    );
    return srv;
  }

  it("pide los obligatorios y los manda en `attributes`", async () => {
    const user = userEvent.setup();
    const { calls } = setup((c) =>
      c.path === "/v1/tenants/demo/register-fields"
        ? { status: 200, body: { fields: [FIELDS[0]] } }
        : c.path === "/v1/tenants/demo/register"
          ? { status: 202, body: {} }
          : undefined,
    );
    await user.type(screen.getByLabelText("Correo electrónico"), "ana@example.com");
    await user.type(screen.getByLabelText("Contraseña"), "una frase larga y segura");
    await user.selectOptions(await screen.findByLabelText(/País/), "py");
    await user.click(screen.getByRole("button", { name: "Crear cuenta" }));
    expect(await screen.findByRole("status")).toBeInTheDocument();
    const post = calls.find((c: Call) => c.method === "POST");
    expect(post?.body).toEqual({
      email: "ana@example.com",
      password: "una frase larga y segura",
      attributes: { pais: "py" },
    });
  });

  it("traduce las razones por campo y marca el campo", async () => {
    const user = userEvent.setup();
    setup((c) =>
      c.path === "/v1/tenants/demo/register-fields"
        ? { status: 200, body: { fields: [FIELDS[0]] } }
        : c.path === "/v1/tenants/demo/register"
          ? { status: 422, body: { code: "ATTRIBUTES_INVALID", reasons: ["pais.required"] } }
          : undefined,
    );
    await user.type(screen.getByLabelText("Correo electrónico"), "ana@example.com");
    await user.type(screen.getByLabelText("Contraseña"), "una frase larga y segura");
    await screen.findByLabelText(/País/);
    await user.click(screen.getByRole("button", { name: "Crear cuenta" }));
    expect(await screen.findByText("Este dato es obligatorio.")).toBeInTheDocument();
    expect(screen.getByLabelText(/País/)).toHaveAttribute("aria-invalid", "true");
  });

  it("sin campos declarados el formulario no cambia", async () => {
    setup((c) =>
      c.path.endsWith("register-fields") ? { status: 200, body: { fields: [] } } : undefined,
    );
    await screen.findByRole("button", { name: "Crear cuenta" });
    expect(screen.queryByText("Datos adicionales")).toBeNull();
  });
});

describe("Mi cuenta: datos adicionales", () => {
  const ME = (values: Record<string, unknown>, fields: unknown[] = FIELDS) => ({
    subject: "u-1",
    email: "ana@example.com",
    displayName: "Ana",
    emailVerified: true,
    hasPassword: true,
    tenant: { id: "t-1", slug: "demo", name: "Demo Corp" },
    mfa: {
      mode: "optional",
      allowedFactors: ["totp"],
      factors: [],
      recoveryRemaining: 0,
      passkeyLogin: false,
    },
    attributes: { fields, values },
  });

  function setup(me: unknown, handler: Handler = () => undefined) {
    const calls: Call[] = [];
    const doFetch = (path: string, init: RequestInit = {}): Promise<Response> => {
      const call: Call = {
        method: init.method ?? "GET",
        path,
        headers: {},
        body: typeof init.body === "string" ? (JSON.parse(init.body) as unknown) : undefined,
      };
      calls.push(call);
      const out =
        handler(call) ??
        (path === "/v1/me" && call.method === "GET"
          ? { status: 200, body: me }
          : path === "/v1/me/sessions"
            ? { status: 200, body: { items: [] } }
            : path === "/v1/me/legal"
              ? { status: 200, body: { accepted: [], pending: [] } }
              : { status: 404 });
      return Promise.resolve(
        new Response(JSON.stringify(out.body ?? {}), {
          status: out.status,
          headers: { "Content-Type": "application/json" },
        }),
      );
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

  it("muestra los campos con sus valores y guarda solo lo que cambió", async () => {
    const user = userEvent.setup();
    const { calls } = setup(ME({ pais: "py", apodo: "ana", edad: 30 }), (c) =>
      c.method === "PATCH" && c.path === "/v1/me/attributes"
        ? {
            status: 200,
            body: { fields: FIELDS, values: { pais: "py", apodo: "anita", edad: 30 } },
          }
        : undefined,
    );
    const section = (await screen.findByRole("heading", { name: "Datos adicionales" })).closest(
      "section",
    );
    if (section === null) throw new Error("sin sección");
    const scope = within(section);
    expect(scope.getByLabelText(/País/)).toHaveValue("py");
    expect(scope.getByLabelText("Apodo")).toHaveValue("ana");
    await user.clear(scope.getByLabelText("Apodo"));
    await user.type(scope.getByLabelText("Apodo"), "anita");
    await user.click(scope.getByRole("button", { name: "Guardar datos" }));
    await waitFor(() => {
      expect(calls.some((c) => c.method === "PATCH")).toBe(true);
    });
    expect(calls.find((c) => c.method === "PATCH")?.body).toEqual({
      attributes: { apodo: "anita" },
    });
    expect(await screen.findByText("Datos actualizados.")).toBeInTheDocument();
  });

  it("no manda nada si no hay cambios y traduce el 422 por campo", async () => {
    const user = userEvent.setup();
    const { calls } = setup(ME({ pais: "py" }), (c) =>
      c.method === "PATCH" ? { status: 422, body: { reasons: ["apodo.maxLength"] } } : undefined,
    );
    const section = (await screen.findByRole("heading", { name: "Datos adicionales" })).closest(
      "section",
    );
    if (section === null) throw new Error("sin sección");
    await user.click(within(section).getByRole("button", { name: "Guardar datos" }));
    expect(calls.some((c) => c.method === "PATCH")).toBe(false);
    await user.type(within(section).getByLabelText("Apodo"), "x");
    await user.click(within(section).getByRole("button", { name: "Guardar datos" }));
    expect(await screen.findByText("El valor es demasiado largo.")).toBeInTheDocument();
    expect(screen.getByRole("alert")).toHaveTextContent("Revisá los campos marcados");
  });

  it("sin campos para la persona no aparece la sección, y el texto del usuario nunca es HTML", async () => {
    setup(ME({}, []));
    await screen.findByRole("heading", { level: 1, name: "Mi cuenta" });
    expect(screen.queryByRole("heading", { name: "Datos adicionales" })).toBeNull();
    cleanup();
    const evil = [{ ...FIELDS[1], label: { es: "<img src=x onerror=alert(1)>" } }];
    setup(ME({ apodo: "<b>hola</b>" }, evil));
    expect(await screen.findByText("<img src=x onerror=alert(1)>")).toBeInTheDocument();
    expect(document.querySelector("img")).toBeNull();
    expect(screen.getByDisplayValue("<b>hola</b>")).toBeInTheDocument();
  });
});
