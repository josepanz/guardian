// Detalle del sitio de captcha (15b): secciones nuevas del editor (casilla, pesos, widget,
// suspendido con bypass advertido), pestañas, eventos (filtros, misma IP, paginado), analytics
// (rango, filtros, tasas, estado vacío, solo horas con actividad) y snippets de integración.
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import {
  metricSeries,
  snippetOf,
  summarize,
  SNIPPET_KINDS,
  SECRET_PLACEHOLDER,
} from "./pages/captcha-site-model";
import { mount, page, type Call, type Handler, type Reply } from "./test/harness";

const T = "/v1/admin/tenants/t-demo";
const SITE = `${T}/captcha-sites/cs-1`;
const config = {
  ladder: [{ minScore: 0, kind: "pow" }],
  powBits: { min: 12, max: 20 },
  riddles: [],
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
const site = (version = 3): Reply => ({
  status: 200,
  body: {
    id: "cs-1",
    name: "principal",
    siteKey: "gck_demo123",
    allowedHosts: ["app.example.org"],
    status: "active",
    hasGatewaySecret: false,
    version,
    config,
  },
});

const event = (n: number, over: Record<string, unknown> = {}): Record<string, unknown> => ({
  id: `00000000-0000-4000-8000-00000000000${String(n)}`,
  ts: `2026-01-01T00:0${String(n)}:00.000Z`,
  outcome: "failed",
  kind: "pow",
  level: 0,
  action: "login",
  hostname: "app.example.org",
  browser: "chrome",
  os: "windows",
  interaction: "click",
  interacted: false,
  solveMs: 812,
  score: 10,
  errorCode: "click_required",
  ...over,
});

function setup(extra?: Handler, permissions?: readonly string[]) {
  const handler: Handler = (c) => {
    const fromExtra = extra?.(c);
    if (fromExtra !== undefined) return fromExtra;
    if (c.method === "GET" && c.path === SITE) return site();
    if (c.method === "PATCH" && c.path === SITE) return site(4);
    return undefined;
  };
  return mount("/captcha/cs-1/config", handler, permissions === undefined ? {} : { permissions });
}
const urlOf = (c: Call): URL => new URL(c.path, "https://x.example.org");

describe("editor: casilla, pesos, widget y suspendido", () => {
  it("precarga y envía las secciones nuevas solo si cambian", async () => {
    const m = setup();
    await screen.findByLabelText("Bits mínimos");
    expect(screen.getByLabelText("Cuándo exigir la casilla")).toHaveValue("never");
    expect(screen.getByLabelText(/Umbral de riesgo para exigir la casilla/)).toHaveValue(35);
    expect(screen.getByLabelText("Modo del widget")).toHaveValue("managed");
    expect(screen.getByLabelText("Qué hace el sitio mientras está suspendido")).toHaveValue(
      "reject",
    );
    expect(screen.getByLabelText("Navegador automatizado (webdriver)")).toHaveValue(40);
    await userEvent.selectOptions(screen.getByLabelText("Cuándo exigir la casilla"), "risk");
    await userEvent.selectOptions(screen.getByLabelText("Modo del widget"), "invisible");
    const weight = screen.getByLabelText("Navegador automatizado (webdriver)");
    await userEvent.clear(weight);
    await userEvent.type(weight, "70");
    await userEvent.click(screen.getByRole("button", { name: "Revisar cambios" }));
    await userEvent.type(screen.getByLabelText(/Motivo del cambio/), "endurecer");
    await userEvent.click(screen.getByRole("button", { name: "Confirmar y guardar" }));
    await screen.findByText(/Configuración guardada/);
    const patch = m.calls.find((c) => c.method === "PATCH");
    expect(patch?.body).toMatchObject({
      config: {
        interaction: { clickMode: "risk", riskThreshold: 35 },
        widget: { mode: "invisible" },
        scoring: { webdriver: 70 },
      },
    });
    expect(Object.keys((patch?.body as { config: object }).config).sort()).toEqual([
      "interaction",
      "scoring",
      "widget",
    ]);
  });

  it("bypass al suspender se advierte con claridad; reject no muestra la alerta", async () => {
    setup();
    await screen.findByLabelText("Bits mínimos");
    expect(screen.queryByText(/NO se verifica a nadie/)).not.toBeInTheDocument();
    await userEvent.selectOptions(
      screen.getByLabelText("Qué hace el sitio mientras está suspendido"),
      "bypass",
    );
    expect(screen.getByRole("alert")).toHaveTextContent(/NO se verifica a nadie/);
  });

  it("valores inválidos dan error local sin request", async () => {
    const m = setup();
    await screen.findByLabelText("Bits mínimos");
    const t = screen.getByLabelText(/Umbral de riesgo para exigir la casilla/);
    await userEvent.clear(t);
    await userEvent.type(t, "150");
    await userEvent.click(screen.getByRole("button", { name: "Revisar cambios" }));
    expect(await screen.findByText("El umbral de la casilla va de 0 a 100.")).toBeInTheDocument();
    expect(m.calls.some((c) => c.method === "PATCH")).toBe(false);
  });
});

describe("pestañas y eventos", () => {
  it("las pestañas son accesibles y se navegan con flechas", async () => {
    setup((c) => (c.path.startsWith(`${SITE}/events`) ? page([]) : undefined));
    await screen.findByLabelText("Bits mínimos");
    const tabs = screen.getAllByRole("tab");
    expect(tabs.map((x) => x.textContent)).toEqual([
      "Configuración",
      "Resumen",
      "Eventos",
      "Analytics",
      "Integración",
    ]);
    expect(tabs[0]).toHaveAttribute("aria-selected", "true");
    tabs[0]?.focus();
    await userEvent.keyboard("{ArrowRight}{ArrowRight}");
    expect(screen.getByRole("tab", { name: "Eventos" })).toHaveAttribute("aria-selected", "true");
    expect(screen.getByRole("tabpanel")).toBeInTheDocument();
  });

  it("lista eventos, filtra por resultado/acción/hostname/fechas y pagina", async () => {
    const m = setup((c) => {
      if (c.method === "GET" && c.path.startsWith(`${SITE}/events`)) {
        const q = urlOf(c).searchParams;
        if (q.get("cursor") === "next")
          return page([event(3, { outcome: "verified", errorCode: null })]);
        return page([event(1), event(2, { outcome: "bypass", interaction: "auto" })], "next");
      }
      return undefined;
    });
    await screen.findByLabelText("Bits mínimos");
    await userEvent.click(screen.getByRole("tab", { name: "Eventos" }));
    const table = await screen.findByRole("table", { name: "Eventos del sitio principal" });
    expect(await within(table).findAllByText("Faltó marcar la casilla")).toHaveLength(2);
    expect(within(table).getAllByText("chrome / windows").length).toBeGreaterThan(0);
    expect(within(table).getByText("Casilla")).toBeInTheDocument();
    expect(within(table).getByText("Automática")).toBeInTheDocument();
    // sin IP ni hash en la pantalla
    expect(document.body.textContent).not.toMatch(/ipH|ip_h/);

    await userEvent.click(screen.getByRole("button", { name: "Cargar más" }));
    await waitFor(() => {
      expect(within(table).getByText("Verificado")).toBeInTheDocument();
    });

    await userEvent.click(screen.getByLabelText("Fallido"));
    await userEvent.click(screen.getByLabelText("Inválido"));
    await userEvent.selectOptions(screen.getByLabelText("Hostname"), "app.example.org");
    await userEvent.type(screen.getByLabelText("Acción"), "login");
    await waitFor(() => {
      const last = m.calls.filter((c) => c.path.startsWith(`${SITE}/events`)).at(-1);
      const q = last === undefined ? undefined : urlOf(last).searchParams;
      expect(q?.get("outcome")).toBe("failed,invalid");
      expect(q?.get("hostname")).toBe("app.example.org");
      expect(q?.get("action")).toBe("login");
      expect(q?.get("limit")).toBe("50");
    });
  });

  it("'misma IP' filtra por el id del evento (nunca por una IP) y se puede quitar", async () => {
    const m = setup((c) =>
      c.method === "GET" && c.path.startsWith(`${SITE}/events`) ? page([event(1)]) : undefined,
    );
    await screen.findByLabelText("Bits mínimos");
    await userEvent.click(screen.getByRole("tab", { name: "Eventos" }));
    await userEvent.click(await screen.findByRole("button", { name: /Misma IP que 00000000/ }));
    await waitFor(() => {
      const last = m.calls.filter((c) => c.path.startsWith(`${SITE}/events`)).at(-1);
      expect(last === undefined ? "" : urlOf(last).searchParams.get("sameIpAs")).toBe(
        "00000000-0000-4000-8000-000000000001",
      );
    });
    expect(screen.getByRole("status")).toHaveTextContent(/misma IP que el evento 00000000/);
    await userEvent.click(screen.getByRole("button", { name: "Quitar filtro de IP" }));
    await waitFor(() => {
      const last = m.calls.filter((c) => c.path.startsWith(`${SITE}/events`)).at(-1);
      expect(last === undefined ? "x" : urlOf(last).searchParams.get("sameIpAs")).toBeNull();
    });
  });

  it("estado vacío", async () => {
    setup((c) => (c.path.startsWith(`${SITE}/events`) ? page([]) : undefined));
    await screen.findByLabelText("Bits mínimos");
    await userEvent.click(screen.getByRole("tab", { name: "Eventos" }));
    expect(await screen.findByText("No hay eventos con estos filtros.")).toBeInTheDocument();
  });
});

describe("analytics", () => {
  const series = [
    {
      bucket: "2026-01-01T10:00:00.000Z",
      issued: 10,
      solved: 8,
      failed: 2,
      redeemed: 7,
      escalated: 3,
    },
    {
      bucket: "2026-01-01T11:00:00.000Z",
      issued: 0,
      solved: 0,
      failed: 0,
      redeemed: 0,
      escalated: 0,
    },
    {
      bucket: "2026-01-01T12:00:00.000Z",
      issued: 10,
      solved: 10,
      failed: 0,
      redeemed: 9,
      escalated: 1,
    },
  ];

  it("summarize: totales, tasas y solo horas con actividad (más nueva primero)", () => {
    const s = summarize(metricSeries(series) ?? []);
    expect(s).toMatchObject({ issued: 20, solved: 18, failed: 2, redeemed: 16, escalated: 4 });
    expect(s.solveRate).toBeCloseTo(0.9);
    expect(s.escalationRate).toBeCloseTo(0.2);
    expect(s.rows.map((r) => r.bucket)).toEqual([
      "2026-01-01T12:00:00.000Z",
      "2026-01-01T10:00:00.000Z",
    ]);
    expect(summarize([]).solveRate).toBeUndefined();
  });

  it("muestra totales, tasas y la serie; los filtros y el rango viajan al endpoint", async () => {
    const m = setup((c) =>
      c.method === "GET" && c.path.startsWith(`${SITE}/metrics`)
        ? { status: 200, body: series }
        : undefined,
    );
    await screen.findByLabelText("Bits mínimos");
    await userEvent.click(screen.getByRole("tab", { name: "Analytics" }));
    const total = await screen.findByText("Totales del período");
    expect(total).toBeInTheDocument();
    expect(screen.getByText("Tasa de resolución").nextElementSibling).toHaveTextContent("90");
    expect(screen.getByText("Tasa de escalamiento").nextElementSibling).toHaveTextContent("20");
    const table = screen.getByRole("table", { name: /Serie horaria/ });
    expect(within(table).getAllByRole("row")).toHaveLength(3); // cabecera + 2 horas con actividad

    await userEvent.selectOptions(screen.getByLabelText("Rango"), "7d");
    await userEvent.selectOptions(screen.getByLabelText("Navegador"), "firefox");
    await userEvent.selectOptions(screen.getByLabelText("Sistema operativo"), "linux");
    await userEvent.selectOptions(screen.getByLabelText("Acción"), "login");
    await userEvent.selectOptions(screen.getByLabelText("Hostname"), "app.example.org");
    await waitFor(() => {
      const last = m.calls.filter((c) => c.path.startsWith(`${SITE}/metrics`)).at(-1);
      const q = last === undefined ? undefined : urlOf(last).searchParams;
      expect(q?.get("hours")).toBe("168");
      expect(q?.get("browser")).toBe("firefox");
      expect(q?.get("os")).toBe("linux");
      expect(q?.get("action")).toBe("login");
      expect(q?.get("hostname")).toBe("app.example.org");
    });
  });

  it("estado vacío sin actividad", async () => {
    setup((c) => (c.path.startsWith(`${SITE}/metrics`) ? { status: 200, body: [] } : undefined));
    await screen.findByLabelText("Bits mínimos");
    await userEvent.click(screen.getByRole("tab", { name: "Analytics" }));
    expect(
      await screen.findByText("Sin actividad en este rango y con estos filtros."),
    ).toBeInTheDocument();
  });
});

describe("integración: snippets", () => {
  it("cubre instalación, HTML, frameworks, migración y variables, con la sitekey y sin secreta", () => {
    expect(SNIPPET_KINDS).toEqual([
      "install",
      "html",
      "explicit",
      "react",
      "next",
      "nestjs",
      "java",
      "migrate",
      "env",
    ]);
    const input = { siteKey: "gck_demo123", baseUrl: "https://auth.example.com/" };
    const all = SNIPPET_KINDS.map((k) => snippetOf(k, input)).join("\n");
    expect(all).toContain("@josepanz/guardian-captcha-widget/react");
    expect(all).toContain("@josepanz/guardian-nestjs/captcha");
    expect(all).toContain("io.github.josepanz.guardian");
    expect(all).toContain("gck_demo123");
    expect(all).toContain("https://auth.example.com/captcha/v1/siteverify");
    expect(all).not.toContain("auth.example.com//");
    expect(all).toContain(SECRET_PLACEHOLDER);
    expect(all).not.toMatch(/gcs\./); // nunca una secreta real
    expect(all).not.toMatch(/genexus|rpg|php|python|dotnet/i);
  });

  it("la pestaña muestra los bloques y 'Copiar' escribe en el portapapeles", async () => {
    const write = vi.fn(() => Promise.resolve());
    Object.defineProperty(navigator, "clipboard", {
      value: { writeText: write },
      configurable: true,
    });
    setup();
    await screen.findByLabelText("Bits mínimos");
    await userEvent.click(screen.getByRole("tab", { name: "Integración" }));
    expect(await screen.findByRole("tab", { name: "Instalación" })).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "CSP de tu página" })).toBeInTheDocument();
    await userEvent.click(screen.getByRole("tab", { name: "NestJS" }));
    await userEvent.click(screen.getByRole("button", { name: "Copiar NestJS" }));
    await waitFor(() => {
      expect(write).toHaveBeenCalledTimes(1);
    });
    const copied = (write.mock.calls[0] as unknown as [string])[0];
    expect(copied).toContain("GuardianCaptchaModule.forRoot");
    expect(copied).toContain(window.location.origin.replace(/\/$/, "") + "/captcha/v1/siteverify");
    expect(await screen.findByText("Copiado: NestJS.")).toBeInTheDocument();
  });

  it("cambiar la URL del servidor actualiza los snippets", async () => {
    setup();
    await screen.findByLabelText("Bits mínimos");
    await userEvent.click(screen.getByRole("tab", { name: "Integración" }));
    const url = await screen.findByLabelText("URL del servidor guardian");
    await userEvent.click(screen.getByRole("tab", { name: "NestJS" }));
    await userEvent.clear(url);
    await userEvent.type(url, "https://id.example.org");
    expect(document.body.textContent).toContain("https://id.example.org/captcha/v1/siteverify");
  });
});
