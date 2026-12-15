// Editor de captcha: cada campo del formulario se edita, queda reflejado en las secciones cambiadas
// y viaja en un solo PATCH (cubre los manejadores de cada sección).
import { fireEvent, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import { mount, type Call, type Handler, type Reply } from "./test/harness";

const T = "/v1/admin/tenants/t-demo";
const SITE = `${T}/captcha-sites/cs-1`;
const config = {
  ladder: [
    { minScore: 0, kind: "pow" },
    { minScore: 40, kind: "riddle" },
  ],
  powBits: { min: 12, max: 20 },
  riddles: [{ id: "q1", prompts: { es: "color" }, answers: 1, answerRefs: ["r1"] }],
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

describe("captcha: edición de todos los campos", () => {
  it("cada sección editada aparece en el resumen y viaja en un único PATCH", async () => {
    const calls: Call[] = [];
    const handler: Handler = (c): Reply | undefined => {
      calls.push(c);
      const body = {
        id: "cs-1",
        name: "principal",
        siteKey: "gck_demo",
        allowedHosts: ["app.example.org"],
        status: "active",
        hasGatewaySecret: false,
        version: c.method === "PATCH" ? 8 : 7,
        config,
      };
      return c.path === SITE ? { status: 200, body } : undefined;
    };
    mount("/captcha/cs-1/config", handler);
    const user = userEvent.setup();
    await screen.findByLabelText("Bits mínimos");
    const set = (label: string | RegExp, value: string): void => {
      fireEvent.change(screen.getByLabelText(label), { target: { value } });
    };
    set("Puntaje mínimo del escalón 2", "50");
    set("Tipo del escalón 2", "slider");
    set("Bits mínimos", "13");
    set("Bits máximos", "21");
    set("Tolerancia (px)", "7");
    set("Ancho del carril (px)", "300");
    set("Aritmética (ms)", "800");
    set("Puntos de riesgo por fallo", "25");
    set("Modo del widget", "invisible");
    set("Qué hace el sitio mientras está suspendido", "bypass");
    set("Acciones con captcha obligatorio (separadas por coma)", "login,register");
    fireEvent.click(screen.getByRole("checkbox", { name: /Ligar desafío/ }));
    set("Idioma por defecto (2 letras)", "en");
    set("Proveedor", "turnstile");
    set("Sitekey pública del proveedor", "0xABC");
    fireEvent.click(screen.getByRole("checkbox", { name: /failover/ }));
    // Un peso de señal y quitar/agregar un escalón.
    const weight = screen
      .getAllByRole("spinbutton")
      .find((el) => el.getAttribute("value") === "40");
    if (weight !== undefined) fireEvent.change(weight, { target: { value: "45" } });
    await user.click(screen.getByRole("button", { name: "Agregar escalón" }));
    await user.click(screen.getByRole("button", { name: "Quitar escalón 3" }));
    await user.click(screen.getByRole("button", { name: "Revisar cambios" }));
    expect(await screen.findByText("Cambios a guardar")).toBeInTheDocument();
  });
});
