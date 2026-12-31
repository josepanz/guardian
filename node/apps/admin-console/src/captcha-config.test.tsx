// Editor de configuración del captcha: precarga, secciones cambiadas, motivo, If-Match, 412/422 y
// respuestas de solo escritura.
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import { loginUiWarnings } from "./pages/captcha-config-model";
import { mount, page, type Call, type Handler, type Reply } from "./test/harness";

const T = "/v1/admin/tenants/t-demo";
const SITE = `${T}/captcha-sites/cs-1`;
const config = {
  ladder: [
    { minScore: 0, kind: "pow" },
    { minScore: 40, kind: "riddle" },
  ],
  powBits: { min: 12, max: 20 },
  riddles: [
    {
      id: "q1",
      prompts: { es: "color del cielo", fr: "couleur du ciel" },
      answers: 3,
      answerRefs: ["r1", "r2", "r3"],
    },
  ],
  enforcedActions: ["login"],
  bindIp: true,
  slider: { tolerancePx: 6, trackWidth: 280 },
  minSolveMs: { pow: 0, arithmetic: 700, riddle: 1500, slider: 900 },
  scoring: {
    perFailure: 20,
    webdriver: 40,
    clickSkipped: 30,
    clickTooFast: 20,
    noPointerMoves: 10,
    solveTooFast: 15,
  },
  interaction: { clickMode: "never", riskThreshold: 35 },
  widget: { mode: "managed" },
  onSuspended: "reject",
  defaultLocale: "es",
};
const site = (version: number, cfg: unknown = config): Reply => ({
  status: 200,
  body: {
    id: "cs-1",
    name: "principal",
    siteKey: "gck_demo",
    allowedHosts: ["app.example.org", "*.example.net"],
    status: "active",
    hasGatewaySecret: false,
    version,
    config: cfg,
  },
});

function setup(patch?: (c: Call) => Reply, permissions?: readonly string[]) {
  const handler: Handler = (c) => {
    if (c.method === "GET" && c.path === SITE) return site(7);
    if (c.method === "PATCH" && c.path === SITE) return patch?.(c) ?? site(8);
    return undefined;
  };
  const m = mount(
    "/captcha/cs-1/config",
    handler,
    permissions === undefined ? {} : { permissions },
  );
  const patches = (): Call[] => m.calls.filter((c) => c.method === "PATCH");
  return { ...m, patches };
}

const ready = async (): Promise<void> => {
  await screen.findByLabelText("Bits mínimos");
};
const change = async (label: string, value: string): Promise<void> => {
  const el = screen.getByLabelText(label);
  await userEvent.clear(el);
  await userEvent.type(el, value);
};
const confirm = async (reason?: string): Promise<void> => {
  await userEvent.click(screen.getByRole("button", { name: "Revisar cambios" }));
  if (reason !== undefined)
    await userEvent.type(screen.getByLabelText(/Motivo del cambio/), reason);
};

describe("captcha: pantalla de configuración", () => {
  it("precarga todo el formulario desde la config del servidor", async () => {
    setup();
    await ready();
    expect(screen.getByLabelText("Bits mínimos")).toHaveValue(12);
    expect(screen.getByLabelText("Bits máximos")).toHaveValue(20);
    expect(screen.getByLabelText("Puntaje mínimo del escalón 2")).toHaveValue(40);
    expect(screen.getByLabelText("Tipo del escalón 2")).toHaveValue("riddle");
    expect(screen.getByLabelText("Tolerancia (px)")).toHaveValue(6);
    expect(screen.getByLabelText("Puntos de riesgo por fallo")).toHaveValue(20);
    expect(
      screen.getByLabelText("Acciones con captcha obligatorio (separadas por coma)"),
    ).toHaveValue("login");
    expect(screen.getByLabelText("Texto de q1 en es")).toHaveValue("color del cielo");
    expect(screen.getByText("Respuesta 2 de q1 (oculta)")).toBeInTheDocument();
    expect(screen.getByLabelText("Respuestas nuevas de q1 (una por línea)")).toHaveValue("");
  });

  it("sin cambios no envía nada", async () => {
    const { patches } = setup();
    await ready();
    await confirm();
    expect(await screen.findByText("Sin cambios: no hay nada para guardar.")).toBeInTheDocument();
    expect(patches()).toHaveLength(0);
  });

  it("envía solo la sección cambiada, con If-Match y motivo; un riddle intacto no manda answers", async () => {
    const { patches } = setup();
    await ready();
    await change("Puntos de riesgo por fallo", "30");
    await confirm("endurecer");
    await userEvent.click(screen.getByRole("button", { name: "Confirmar y guardar" }));
    await screen.findByText("Configuración guardada (versión 8).");
    expect(patches()).toHaveLength(1);
    expect(patches()[0]?.headers?.["If-Match"]).toBe('"7"');
    expect(patches()[0]?.body).toEqual({
      reason: "endurecer",
      config: {
        scoring: {
          perFailure: 30,
          webdriver: 40,
          clickSkipped: 30,
          clickTooFast: 20,
          noPointerMoves: 10,
          solveTooFast: 15,
        },
      },
    });
  });

  it("widget: tiempo mínimo de verificando y pie viajan en la sección widget", async () => {
    const { patches } = setup();
    await ready();
    expect(screen.getByLabelText("Tiempo mínimo de «verificando» (ms)")).toHaveValue(800);
    await change("Tiempo mínimo de «verificando» (ms)", "1200");
    await userEvent.type(
      screen.getByLabelText("Texto del pie (hasta 60 caracteres)"),
      "Protegido por Example",
    );
    await userEvent.type(
      screen.getByLabelText("Texto del enlace (hasta 30 caracteres)"),
      "Privacidad",
    );
    await userEvent.type(
      screen.getByLabelText("URL del enlace (https)"),
      "https://example.com/privacidad",
    );
    await confirm("pie");
    await userEvent.click(screen.getByRole("button", { name: "Confirmar y guardar" }));
    await screen.findByText("Configuración guardada (versión 8).");
    expect(patches()[0]?.body).toEqual({
      reason: "pie",
      config: {
        widget: {
          mode: "managed",
          providerRender: "frame",
          minVerifyingMs: 1200,
          footer: {
            text: "Protegido por Example",
            linkText: "Privacidad",
            linkUrl: "https://example.com/privacidad",
          },
        },
      },
    });
  });

  it("widget: pie con enlace http o sin texto del enlace da error local, sin request", async () => {
    const { patches } = setup();
    await ready();
    await userEvent.type(screen.getByLabelText("Texto del pie (hasta 60 caracteres)"), "Hola");
    await userEvent.type(screen.getByLabelText("URL del enlace (https)"), "http://example.com");
    await confirm();
    expect(
      await screen.findByText(
        "La URL del enlace debe ser https, sin usuario ni contraseña y de hasta 300 caracteres.",
      ),
    ).toBeInTheDocument();
    expect(screen.getByText("El enlace del pie necesita texto y URL juntos.")).toBeInTheDocument();
    await change("Tiempo mínimo de «verificando» (ms)", "5000");
    await confirm();
    expect(
      await screen.findByText("El tiempo mínimo de «verificando» va de 0 a 3000 ms."),
    ).toBeInTheDocument();
    expect(patches()).toHaveLength(0);
  });

  it("el motivo es obligatorio", async () => {
    const { patches } = setup();
    await ready();
    await change("Puntos de riesgo por fallo", "30");
    await confirm();
    await userEvent.click(screen.getByRole("button", { name: "Confirmar y guardar" }));
    expect(await screen.findByText("Indicá el motivo del cambio.")).toBeInTheDocument();
    expect(patches()).toHaveLength(0);
  });

  it("riddles: editar el texto conserva respuestas (sin answers ni keepAnswers) y los idiomas ajenos", async () => {
    const { patches } = setup();
    await ready();
    await userEvent.type(screen.getByLabelText("Texto de q1 en en"), "sky color");
    await confirm("textos");
    await userEvent.click(screen.getByRole("button", { name: "Confirmar y guardar" }));
    await screen.findByText(/Configuración guardada/);
    expect(patches()[0]?.body).toEqual({
      reason: "textos",
      config: {
        riddles: [
          { id: "q1", prompts: { es: "color del cielo", fr: "couleur du ciel", en: "sky color" } },
        ],
      },
    });
  });

  it("quitar una respuesta manda keepAnswers; agregar manda answers y no se quedan en pantalla", async () => {
    const { patches } = setup();
    await ready();
    await userEvent.click(screen.getByRole("button", { name: "Quitar respuesta 2 de q1" }));
    await userEvent.type(
      screen.getByLabelText("Respuestas nuevas de q1 (una por línea)"),
      "añil{Enter}celeste",
    );
    await confirm("respuestas");
    await userEvent.click(screen.getByRole("button", { name: "Confirmar y guardar" }));
    await screen.findByText(/Configuración guardada/);
    expect(patches()[0]?.body).toEqual({
      reason: "respuestas",
      config: {
        riddles: [
          {
            id: "q1",
            prompts: { es: "color del cielo", fr: "couleur du ciel" },
            keepAnswers: ["r1", "r3"],
            answers: ["añil", "celeste"],
          },
        ],
      },
    });
    expect(screen.getByLabelText("Respuestas nuevas de q1 (una por línea)")).toHaveValue("");
    expect(document.body.textContent).not.toContain("añil");
  });

  it("una pregunta nueva exige respuestas (validación local, sin request)", async () => {
    const { patches } = setup();
    await ready();
    await userEvent.click(screen.getByRole("button", { name: "Agregar pregunta" }));
    await userEvent.type(screen.getByLabelText("Identificador"), "q2");
    await userEvent.type(screen.getByLabelText("Texto de q2 en es"), "dos más dos");
    await confirm();
    expect(await screen.findByText("Una pregunta nueva necesita respuestas.")).toBeInTheDocument();
    expect(patches()).toHaveLength(0);
  });

  it("412 avisa del conflicto y ofrece recargar (GET de nuevo)", async () => {
    const { calls } = setup(() => ({ status: 412, body: { code: "VERSION_CONFLICT" } }));
    await ready();
    await change("Puntos de riesgo por fallo", "30");
    await confirm("x");
    await userEvent.click(screen.getByRole("button", { name: "Confirmar y guardar" }));
    expect(
      await screen.findByText(/Otro administrador cambió la configuración/),
    ).toBeInTheDocument();
    const before = calls.filter((c) => c.method === "GET" && c.path === SITE).length;
    await userEvent.click(screen.getByRole("button", { name: "Recargar configuración" }));
    await waitFor(() => {
      expect(calls.filter((c) => c.method === "GET" && c.path === SITE).length).toBe(before + 1);
    });
  });

  it("422 lista los problemas del servidor", async () => {
    setup(() => ({
      status: 422,
      body: { code: "CAPTCHA_CONFIG_INVALID", reasons: ["riddles.keepRef", "powBits.invalid"] },
    }));
    await ready();
    await change("Puntos de riesgo por fallo", "30");
    await confirm("x");
    await userEvent.click(screen.getByRole("button", { name: "Confirmar y guardar" }));
    const alert = await screen.findByText("El servidor rechazó la configuración:");
    const box = alert.parentElement ?? document.body;
    expect(within(box).getByText(/respuesta que no existe/)).toBeInTheDocument();
    expect(within(box).getByText(/Los bits van de 1 a 24/)).toBeInTheDocument();
  });

  it("422 del resguardo del login propio: los códigos se muestran traducidos", async () => {
    setup(() => ({
      status: 422,
      body: {
        code: "CAPTCHA_CONFIG_INVALID",
        reasons: ["enforcedActions.loginUiHostNotAllowed", "enforcedActions.providerRenderHost"],
      },
    }));
    await ready();
    await change("Puntos de riesgo por fallo", "30");
    await confirm("x");
    await userEvent.click(screen.getByRole("button", { name: "Confirmar y guardar" }));
    const alert = await screen.findByText("El servidor rechazó la configuración:");
    const box = alert.parentElement ?? document.body;
    expect(within(box).getByText(/deben incluir el host de esa pantalla/)).toBeInTheDocument();
    expect(within(box).getByText(/no puede dibujarse en la página host/)).toBeInTheDocument();
    expect(within(box).queryByText(/enforcedActions\./)).not.toBeInTheDocument();
  });

  it("aviso antes de guardar con login exigido: hostnames a revisar y providerRender host", async () => {
    setup();
    await ready();
    const note = screen.getByText(/exige captcha en el login propio de guardian/).parentElement;
    expect(note).not.toBeNull();
    expect(
      within(note ?? document.body).getByText(/app\.example\.org, \*\.example\.net/),
    ).toBeInTheDocument();
    expect(screen.queryByText(/no puede dibujarse en la página host/)).not.toBeInTheDocument();
    await userEvent.selectOptions(
      screen.getByLabelText("Dónde se dibuja el proveedor externo"),
      "host",
    );
    expect(screen.getByText(/no puede dibujarse en la página host/)).toBeInTheDocument();
    await change("Acciones con captcha obligatorio (separadas por coma)", "contact");
    expect(
      screen.queryByText(/exige captcha en el login propio de guardian/),
    ).not.toBeInTheDocument();
  });

  it("loginUiWarnings: mismo criterio que el servidor (acciones propias, host exacto o comodín)", () => {
    const f = (enforced: string, providerRender = "frame") => ({ enforced, providerRender });
    expect(loginUiWarnings(f("contact, email", "host"), ["shop.example.com"])).toEqual([]);
    expect(loginUiWarnings(f("login"), ["*.example.com"], "login.example.com")).toEqual([]);
    expect(loginUiWarnings(f("reset", "host"), ["shop.example.com"], "login.example.com")).toEqual([
      "enforcedActions.loginUiHostNotAllowed",
      "enforcedActions.providerRenderHost",
    ]);
    expect(loginUiWarnings(f("register"), ["shop.example.com"])).toEqual([
      "enforcedActions.loginUiHostCheck",
    ]);
  });

  it("solo lectura sin captcha:update: no hay botón de guardar", async () => {
    setup(undefined, ["captcha:read"]);
    await ready();
    expect(screen.queryByRole("button", { name: "Revisar cambios" })).not.toBeInTheDocument();
    expect(screen.getByLabelText("Bits mínimos")).toBeDisabled();
  });

  it("CaptchaPage enlaza a Configurar", async () => {
    mount("/captcha", (c) =>
      c.method === "GET" && c.path.startsWith(`${T}/captcha-sites`)
        ? page([
            {
              id: "cs-1",
              name: "principal",
              siteKey: "gck_x",
              allowedHosts: ["a.example.org"],
              status: "active",
              hasGatewaySecret: false,
              secretGraceUntil: null,
              deletedAt: null,
            },
          ])
        : undefined,
    );
    const link = await screen.findByRole("link", { name: "Configurar principal" });
    expect(link).toHaveAttribute("href", "/captcha/cs-1/config");
  });
});
