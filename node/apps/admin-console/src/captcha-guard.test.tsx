// Oleada 16b del panel de captcha: tasa de verificación (con ayuda), gracia al rotar, campos de
// gateway (puntaje y bits de failover), límite de tasa, IP y User-Agent en claro (aviso, borrado),
// filtros de métricas por proveedor y nivel, y filtros/columnas de IP y User-Agent en eventos.
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import { changedSections, formFromConfig, sectionsOf } from "./pages/captcha-config-model";
import { captchaEvent, hasClientData } from "./pages/captcha-site-model";
import { mount, page, type Call, type Handler, type Reply } from "./test/harness";

const T = "/v1/admin/tenants/t-demo";
const LIST = `${T}/captcha-sites`;
const SITE = `${LIST}/cs-1`;
const urlOf = (c: Call): URL => new URL(c.path, "https://x.example.org");

const config: Record<string, unknown> = {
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
  gateway: {
    provider: "recaptcha",
    siteKey: "pub",
    failover: true,
    minScore: 0.5,
    clientFailoverExtraBits: 2,
  },
  rateLimit: {},
  events: { storeClientIp: false, storeUserAgent: false },
};
const siteBody = (over: Record<string, unknown> = {}, version = 3): Reply => ({
  status: 200,
  body: {
    id: "cs-1",
    name: "principal",
    siteKey: "gck_demo123",
    allowedHosts: ["app.example.org"],
    status: "active",
    hasGatewaySecret: true,
    verifiedRate: 0.875,
    version,
    config: { ...config, ...over },
  },
});

function editor(
  extra?: Handler,
  cfg: Record<string, unknown> = {},
  permissions?: readonly string[],
) {
  const handler: Handler = (c) => {
    const fromExtra = extra?.(c);
    if (fromExtra !== undefined) return fromExtra;
    if (c.method === "GET" && c.path === SITE) return siteBody(cfg);
    if (c.method === "PATCH" && c.path === SITE) return siteBody(cfg, 4);
    return undefined;
  };
  return mount("/captcha/cs-1/config", handler, permissions === undefined ? {} : { permissions });
}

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
  interaction: "auto",
  interacted: null,
  solveMs: 100,
  score: 10,
  errorCode: "gateway-hostname-mismatch",
  ...over,
});

describe("lista de sitios: tasa de verificación y gracia al rotar", () => {
  const live = {
    id: "cs-1",
    name: "web",
    siteKey: "gck_1",
    allowedHosts: ["a.example.com"],
    status: "active",
    hasGatewaySecret: false,
    secretGraceUntil: null,
    deletedAt: null,
  };
  const list =
    (rate: number | null | undefined): Handler =>
    (c) => {
      if (c.method === "GET" && c.path.startsWith(LIST)) {
        return page([{ ...live, ...(rate === undefined ? {} : { verifiedRate: rate }) }]);
      }
      if (c.method === "POST" && c.path.endsWith("/rotate-secret")) {
        return { status: 200, body: { ...live, secret: "gcs.cs-1.nueva" } };
      }
      if (c.method === "POST" && c.path.endsWith("/rotate-sitekey")) {
        return { status: 200, body: live };
      }
      return undefined;
    };

  it("muestra el porcentaje con ayuda; sin emisiones o con servidor viejo, «—»", async () => {
    mount("/captcha", list(0.875));
    const table = await screen.findByRole("table");
    expect(within(table).getByRole("columnheader", { name: /Verificados \(24 h\)/ })).toBeVisible();
    expect(await within(table).findByText(/87[,.]5\s?%/)).toBeInTheDocument();
    expect(within(table).getByRole("button", { name: /Verificados \(24 h\)/ })).toBeInTheDocument();
  });

  it.each([null, undefined])("verifiedRate %s se muestra como «—»", async (rate) => {
    mount("/captcha", list(rate));
    const table = await screen.findByRole("table");
    const row = (await within(table).findByText("web")).closest("tr");
    expect(row).not.toBeNull();
    expect(within(row as HTMLElement).getAllByText("—").length).toBeGreaterThan(0);
  });

  it("la gracia se envía solo si se escribe (0 a 168) en ambas rotaciones", async () => {
    const m = mount("/captcha", list(0.5));
    await screen.findByRole("table");
    await userEvent.click(await screen.findByRole("button", { name: "Rotar secreta de web" }));
    await screen.findByText(/Secreta rotada|rotada/i);
    const first = m.calls.find((c) => c.path.endsWith("/rotate-secret"));
    expect(first?.body).toEqual({});

    await userEvent.type(screen.getByLabelText("Gracia al rotar (horas, 0 a 168)"), "6");
    await userEvent.click(screen.getByRole("button", { name: "Rotar sitekey de web" }));
    await waitFor(() => {
      expect(m.calls.find((c) => c.path.endsWith("/rotate-sitekey"))?.body).toEqual({
        graceHours: 6,
      });
    });
    await userEvent.click(screen.getByRole("button", { name: "Rotar secreta de web" }));
    await waitFor(() => {
      expect(m.calls.filter((c) => c.path.endsWith("/rotate-secret")).at(-1)?.body).toEqual({
        graceHours: 6,
      });
    });
  });

  it.each(["169", "-1", "1.5"])("gracia %s: error local y sin request", async (value) => {
    const m = mount("/captcha", list(0.5));
    await screen.findByRole("button", { name: "Rotar secreta de web" });
    const input = screen.getByLabelText("Gracia al rotar (horas, 0 a 168)");
    await userEvent.type(input, value);
    await userEvent.click(screen.getByRole("button", { name: "Rotar secreta de web" }));
    expect(await screen.findByText(/entero de 0 a 168 horas/)).toBeInTheDocument();
    expect(m.calls.some((c) => c.method === "POST")).toBe(false);
  });

  it("0 es válido (corta la anterior al instante)", async () => {
    const m = mount("/captcha", list(0.5));
    await screen.findByRole("button", { name: "Rotar secreta de web" });
    await userEvent.type(screen.getByLabelText("Gracia al rotar (horas, 0 a 168)"), "0");
    await userEvent.click(screen.getByRole("button", { name: "Rotar secreta de web" }));
    await waitFor(() => {
      expect(m.calls.find((c) => c.path.endsWith("/rotate-secret"))?.body).toEqual({
        graceHours: 0,
      });
    });
  });

  it("sin permiso de actualizar no hay campo de gracia", async () => {
    mount("/captcha", list(0.5), { permissions: ["captcha:read"] });
    await screen.findByRole("table");
    expect(screen.queryByLabelText("Gracia al rotar (horas, 0 a 168)")).not.toBeInTheDocument();
  });
});

describe("editor: gateway, límite de tasa y datos del cliente", () => {
  it("muestra la tasa de verificación del detalle y precarga los campos nuevos", async () => {
    editor(undefined, {
      rateLimit: { issuePerMinute: 20 },
      events: { storeClientIp: true, storeUserAgent: false, retentionDays: 14 },
    });
    await screen.findByLabelText("Bits mínimos");
    expect(screen.getByText(/Verificados en las últimas 24 h: 87[,.]5\s?%/)).toBeInTheDocument();
    expect(screen.getByLabelText("Puntaje mínimo de reCAPTCHA v3 (0 a 1)")).toHaveValue("0.5");
    expect(
      screen.getByLabelText("Bits extra de PoW si el proveedor falla en el navegador (0 a 8)"),
    ).toHaveValue(2);
    expect(screen.getByLabelText("Emisiones (issue) por minuto")).toHaveValue(20);
    expect(screen.getByLabelText(/Resoluciones y canjes/)).toHaveValue(null);
    expect(screen.getByRole("checkbox", { name: /Guardar la IP en claro/ })).toBeChecked();
    expect(
      screen.getByRole("checkbox", { name: /Guardar el User-Agent en claro/ }),
    ).not.toBeChecked();
    expect(
      screen.getByLabelText("Retención de los eventos de este sitio (días, vacío = la global)"),
    ).toHaveValue(14);
  });

  it("apagado por defecto: sin aviso; al activar IP o User-Agent aparece el aviso de datos personales", async () => {
    editor();
    await screen.findByLabelText("Bits mínimos");
    expect(screen.getByRole("checkbox", { name: /Guardar la IP en claro/ })).not.toBeChecked();
    expect(screen.queryByText(/Atención: la IP/)).not.toBeInTheDocument();
    await userEvent.click(screen.getByRole("checkbox", { name: /Guardar el User-Agent en claro/ }));
    const notes = screen.getAllByRole("note").map((n) => n.textContent);
    expect(notes.some((n) => /datos personales.*base legal.*retención/s.test(n))).toBe(true);
  });

  it("envía solo las secciones cambiadas: events, rateLimit y gateway", async () => {
    const m = editor();
    const user = userEvent.setup();
    await screen.findByLabelText("Bits mínimos");
    await user.click(screen.getByRole("checkbox", { name: /Guardar la IP en claro/ }));
    await user.type(
      screen.getByLabelText("Retención de los eventos de este sitio (días, vacío = la global)"),
      "7",
    );
    await user.type(screen.getByLabelText("Emisiones (issue) por minuto"), "30");
    await user.type(screen.getByLabelText("Verificaciones (siteverify) por minuto"), "300");
    const score = screen.getByLabelText("Puntaje mínimo de reCAPTCHA v3 (0 a 1)");
    await user.clear(score);
    await user.type(score, "0,8");
    const bits = screen.getByLabelText(
      "Bits extra de PoW si el proveedor falla en el navegador (0 a 8)",
    );
    await user.clear(bits);
    await user.type(bits, "4");
    await user.click(screen.getByRole("button", { name: "Revisar cambios" }));
    await user.type(screen.getByLabelText(/Motivo del cambio/), "investigar abuso");
    await user.click(screen.getByRole("button", { name: "Confirmar y guardar" }));
    await screen.findByText(/Configuración guardada/);
    const patch = m.calls.find((c) => c.method === "PATCH");
    expect(patch?.body).toMatchObject({
      config: {
        events: { storeClientIp: true, storeUserAgent: false, retentionDays: 7 },
        rateLimit: { issuePerMinute: 30, siteverifyPerMinute: 300 },
        gateway: {
          provider: "recaptcha",
          siteKey: "pub",
          failover: true,
          minScore: 0.8,
          clientFailoverExtraBits: 4,
        },
      },
    });
    expect(Object.keys((patch?.body as { config: object }).config).sort()).toEqual([
      "events",
      "gateway",
      "rateLimit",
    ]);
  });

  it.each([
    [
      "Puntaje mínimo",
      "Puntaje mínimo de reCAPTCHA v3 (0 a 1)",
      "1.5",
      "El puntaje mínimo va de 0 a 1.",
    ],
    [
      "Bits extra",
      "Bits extra de PoW si el proveedor falla en el navegador (0 a 8)",
      "9",
      "Los bits extra de failover van de 0 a 8.",
    ],
    [
      "Retención",
      "Retención de los eventos de este sitio (días, vacío = la global)",
      "400",
      "La retención va de 1 a 365 días.",
    ],
    ["Límite", "Emisiones (issue) por minuto", "0", "El límite de emisiones va de 1 a 100000."],
  ])("%s inválido: error local sin request", async (_name, label, value, message) => {
    const m = editor();
    await screen.findByLabelText("Bits mínimos");
    const input = screen.getByLabelText(label);
    await userEvent.clear(input);
    await userEvent.type(input, value);
    await userEvent.click(screen.getByRole("button", { name: "Revisar cambios" }));
    expect(await screen.findByText(message)).toBeInTheDocument();
    expect(m.calls.some((c) => c.method === "PATCH")).toBe(false);
  });

  it("el servidor rechaza una sección nueva y el código se explica en el idioma del panel", async () => {
    editor((c) =>
      c.method === "PATCH"
        ? {
            status: 422,
            body: {
              title: "Entidad no procesable",
              code: "CAPTCHA_CONFIG_INVALID",
              reasons: ["events.retentionDays", "rateLimit.otra"],
            },
          }
        : undefined,
    );
    const user = userEvent.setup();
    await screen.findByLabelText("Bits mínimos");
    await user.click(screen.getByRole("checkbox", { name: /Guardar la IP en claro/ }));
    await user.click(screen.getByRole("button", { name: "Revisar cambios" }));
    await user.type(screen.getByLabelText(/Motivo del cambio/), "x");
    await user.click(screen.getByRole("button", { name: "Confirmar y guardar" }));
    expect(await screen.findByText("La retención va de 1 a 365 días.")).toBeInTheDocument();
    expect(screen.getByText("rateLimit.otra")).toBeInTheDocument();
  });

  it("borrar IP y User-Agent ya guardados: confirma, llama al endpoint y avisa la cantidad", async () => {
    const m = editor((c) =>
      c.method === "POST" && c.path === `${SITE}/events/clear-client-data`
        ? { status: 200, body: { cleared: 12 } }
        : undefined,
    );
    const user = userEvent.setup();
    await screen.findByLabelText("Bits mínimos");
    await user.click(screen.getByRole("button", { name: "Borrar IP y User-Agent ya guardados" }));
    expect(m.calls.some((c) => c.path.endsWith("/clear-client-data"))).toBe(false); // pide confirmación
    await user.click(screen.getByRole("button", { name: /Confirmar|Sí/ }));
    expect(
      await screen.findByText("Se borraron la IP y el User-Agent de 12 eventos."),
    ).toBeInTheDocument();
    expect(m.calls.filter((c) => c.path.endsWith("/clear-client-data"))).toHaveLength(1);
  });

  it("solo lectura: campos deshabilitados y sin botón de borrado", async () => {
    editor(undefined, {}, ["captcha:read"]);
    await screen.findByLabelText("Bits mínimos");
    expect(screen.getByRole("checkbox", { name: /Guardar la IP en claro/ })).toBeDisabled();
    expect(screen.getByLabelText("Emisiones (issue) por minuto")).toBeDisabled();
    expect(
      screen.queryByRole("button", { name: "Borrar IP y User-Agent ya guardados" }),
    ).not.toBeInTheDocument();
  });
});

describe("analytics: proveedor y nivel", () => {
  it("los filtros viajan al endpoint con sus valores cerrados", async () => {
    const m = editor((c) =>
      c.method === "GET" && c.path.startsWith(`${SITE}/metrics`)
        ? { status: 200, body: [] }
        : undefined,
    );
    await screen.findByLabelText("Bits mínimos");
    await userEvent.click(screen.getByRole("tab", { name: "Analytics" }));
    await userEvent.selectOptions(await screen.findByLabelText("Proveedor"), "turnstile");
    await userEvent.selectOptions(screen.getByLabelText("Nivel"), "failover");
    await waitFor(() => {
      const last = m.calls.filter((c) => c.path.startsWith(`${SITE}/metrics`)).at(-1);
      const q = last === undefined ? undefined : urlOf(last).searchParams;
      expect(q?.get("provider")).toBe("turnstile");
      expect(q?.get("level")).toBe("failover");
    });
    const level = screen.getByLabelText("Nivel");
    expect(
      within(level)
        .getAllByRole("option")
        .map((o) => o.getAttribute("value")),
    ).toEqual([
      "",
      "pow",
      "arithmetic",
      "riddle",
      "slider",
      "gateway",
      "bypass",
      "failover",
      "other",
    ]);
  });
});

describe("eventos: IP y User-Agent en claro", () => {
  const eventsHandler =
    (rows: Record<string, unknown>[]): Handler =>
    (c) =>
      c.method === "GET" && c.path.startsWith(`${SITE}/events`) ? page(rows) : undefined;

  it("sin datos en claro no hay columnas de IP ni User-Agent", async () => {
    editor(eventsHandler([event(1), event(2)]));
    await screen.findByLabelText("Bits mínimos");
    await userEvent.click(screen.getByRole("tab", { name: "Eventos" }));
    const table = await screen.findByRole("table", { name: "Eventos del sitio principal" });
    await within(table).findAllByText("El proveedor informó otro hostname");
    expect(within(table).queryByRole("columnheader", { name: "IP" })).not.toBeInTheDocument();
    expect(
      within(table).queryByRole("columnheader", { name: "User-Agent" }),
    ).not.toBeInTheDocument();
  });

  it("con datos en claro aparecen la columna IP y el User-Agent desplegable, como texto", async () => {
    editor(
      eventsHandler([
        event(1, { ip: "203.0.113.7", userAgent: "<b>Mozilla</b>" }),
        event(2, { ip: null, userAgent: null }),
      ]),
    );
    await screen.findByLabelText("Bits mínimos");
    await userEvent.click(screen.getByRole("tab", { name: "Eventos" }));
    const table = await screen.findByRole("table", { name: "Eventos del sitio principal" });
    expect(await within(table).findByRole("columnheader", { name: "IP" })).toBeInTheDocument();
    expect(within(table).getByRole("columnheader", { name: "Cliente" })).toBeInTheDocument();
    expect(within(table).getByText("203.0.113.7")).toBeInTheDocument();
    expect(within(table).getByText("<b>Mozilla</b>")).toBeInTheDocument(); // texto, no HTML
    expect(table.querySelector("b")).toBeNull();
  });

  it("los filtros de IP exacta, prefijo y User-Agent se aplican con el botón (no a cada tecla)", async () => {
    const m = editor(eventsHandler([event(1)]));
    const user = userEvent.setup();
    await screen.findByLabelText("Bits mínimos");
    await user.click(screen.getByRole("tab", { name: "Eventos" }));
    await screen.findByRole("table", { name: "Eventos del sitio principal" });
    const before = m.calls.filter((c) => c.path.startsWith(`${SITE}/events`)).length;
    await user.type(screen.getByLabelText("IP exacta"), "203.0.113.7");
    await user.type(screen.getByLabelText("Prefijo de IP"), "2001:db8:");
    await user.type(screen.getByLabelText("User-Agent contiene"), "Firefox");
    expect(m.calls.filter((c) => c.path.startsWith(`${SITE}/events`))).toHaveLength(before);
    await user.click(screen.getByRole("button", { name: "Aplicar filtros de IP y User-Agent" }));
    await waitFor(() => {
      const last = m.calls.filter((c) => c.path.startsWith(`${SITE}/events`)).at(-1);
      const q = last === undefined ? undefined : urlOf(last).searchParams;
      expect(q?.get("ip")).toBe("203.0.113.7");
      expect(q?.get("ipPrefix")).toBe("2001:db8:");
      expect(q?.get("userAgent")).toBe("Firefox");
    });
  });
});

describe("modelo: campos nuevos", () => {
  it("captchaEvent tolera servidores sin ip/userAgent y hasClientData lo detecta", () => {
    const base = event(1);
    const parsed = captchaEvent(base);
    expect(parsed).toMatchObject({ ip: null, userAgent: null });
    expect(hasClientData(parsed === undefined ? [] : [parsed])).toBe(false);
    const withIp = captchaEvent({ ...base, ip: "10.0.0.1" });
    expect(hasClientData(withIp === undefined ? [] : [withIp])).toBe(true);
  });

  it("formFromConfig y sectionsOf: defaults de un servidor anterior y secciones siempre válidas", () => {
    const form = formFromConfig({
      ...config,
      gateway: { provider: "turnstile", siteKey: "k", failover: false },
      rateLimit: undefined,
      events: undefined,
    });
    expect(form).toMatchObject({
      gatewayMinScore: "0.5",
      gatewayExtraBits: "2",
      rateIssue: "",
      storeIp: true,
      storeUa: true,
      eventsRetention: "",
    });
    const { values, errors } = sectionsOf(form);
    expect(errors).toEqual([]);
    expect(values.rateLimit).toEqual({});
    expect(values.events).toEqual({ storeClientIp: true, storeUserAgent: true });
    expect(values.gateway).toMatchObject({ minScore: 0.5, clientFailoverExtraBits: 2 });
    expect(sectionsOf({ ...form, gatewayMinScore: "0,25" }).values.gateway).toMatchObject({
      minScore: 0.25,
    });
    expect(sectionsOf({ ...form, gatewayMinScore: "1.01" }).errors).toContain("gateway.minScore");
    expect(sectionsOf({ ...form, rateRedeem: "100001" }).errors).toContain(
      "rateLimit.redeemPerMinute",
    );
  });
});

describe("editor: escalada por volumen (oleada 17)", () => {
  it("precarga los defaults de un servidor anterior y no envía la sección si no cambia", () => {
    const form = formFromConfig(config);
    expect(form).toMatchObject({
      escEnabled: true,
      escWindow: "600",
      escEvery: "10",
      escPowBits: "2",
      escRequireGateway: "20",
      escBlockAt: "",
      escFailoverQuota: "2",
    });
    expect(sectionsOf(form).values.escalation).toEqual({
      enabled: true,
      windowSeconds: 600,
      everyAttempts: 10,
      powBitsPerStep: 2,
      requireGatewayAt: 20,
      blockAt: null,
      failoverQuota: 2,
    });
    expect(changedSections(form, form).names).toEqual([]);
    // null explícito = nunca forzar el gateway
    expect(
      formFromConfig({ ...config, escalation: { requireGatewayAt: null, blockAt: 50 } }),
    ).toMatchObject({ escRequireGateway: "", escBlockAt: "50" });
  });

  it.each([
    [{ escWindow: "59" }, "escalation.windowSeconds"],
    [{ escEvery: "1" }, "escalation.everyAttempts"],
    [{ escPowBits: "9" }, "escalation.powBitsPerStep"],
    [{ escFailoverQuota: "21" }, "escalation.failoverQuota"],
    [{ escRequireGateway: "0" }, "escalation.requireGatewayAt"],
    [{ escBlockAt: "20" }, "escalation.blockAt"],
    [{ escBlockAt: "x" }, "escalation.blockAt"],
  ])("valida %j con %s", (patch, code) => {
    expect(sectionsOf({ ...formFromConfig(config), ...patch }).errors).toContain(code);
  });

  it("blockAt menor es válido si se apaga el umbral del gateway", () => {
    const { errors, values } = sectionsOf({
      ...formFromConfig(config),
      escRequireGateway: "",
      escBlockAt: "5",
    });
    expect(errors).toEqual([]);
    expect(values.escalation).toMatchObject({ requireGatewayAt: null, blockAt: 5 });
  });

  it("muestra la sección con su ayuda (PoW es costo) y envía solo `escalation`", async () => {
    const m = editor();
    const user = userEvent.setup();
    await screen.findByLabelText("Bits mínimos");
    expect(screen.getByRole("heading", { name: "Escalada por volumen" })).toBeInTheDocument();
    const every = screen.getByLabelText("Escalar cada N pasos (2 a 1000)");
    expect(every).toHaveValue(10);
    await user.clear(every);
    await user.type(every, "5");
    await user.type(
      screen.getByLabelText("Bloquear con 429 desde N pasos (vacío = sin bloqueo)"),
      "60",
    );
    await user.click(screen.getByRole("button", { name: "Revisar cambios" }));
    await user.type(screen.getByLabelText(/Motivo del cambio/), "endurecer alta");
    await user.click(screen.getByRole("button", { name: "Confirmar y guardar" }));
    await screen.findByText(/Configuración guardada/);
    const patch = m.calls.find((c) => c.method === "PATCH");
    expect((patch?.body as { config: Record<string, unknown> }).config).toEqual({
      escalation: {
        enabled: true,
        windowSeconds: 600,
        everyAttempts: 5,
        powBitsPerStep: 2,
        requireGatewayAt: 20,
        blockAt: 60,
        failoverQuota: 2,
      },
    });
  });

  it("un blockAt que no supera al umbral del gateway da error local y no envía nada", async () => {
    const m = editor();
    const user = userEvent.setup();
    await screen.findByLabelText("Bits mínimos");
    await user.type(
      screen.getByLabelText("Bloquear con 429 desde N pasos (vacío = sin bloqueo)"),
      "10",
    );
    await user.click(screen.getByRole("button", { name: "Revisar cambios" }));
    expect(await screen.findByText(/debe ser mayor que el umbral del gateway/)).toBeInTheDocument();
    expect(m.calls.some((c) => c.method === "PATCH")).toBe(false);
  });
});
