// Consola 1.13.0: filtros del listado, fichas de hostnames, resumen, cadena del desafío,
// exportación, orígenes con más fallos, analytics con totales, CSP de integración, apariencia,
// etiquetas de estado y lectura de recursos (dedupe y aborto).
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import { Badge, StateBadge } from "./components/ui";
import { isHostPattern } from "./components/HostChips";
import { I18nProvider } from "./i18n/I18nProvider";
import { cspSnippet, groupByDay, metrics, summarize } from "./pages/captcha-site-model";
import { SCHEME_STORAGE_KEY, readStoredScheme } from "./theme/scheme-storage";
import { mount, page, type Call, type Handler } from "./test/harness";

const T = "/v1/admin/tenants/t-demo";
const LIST = `${T}/captcha-sites`;
const SITE = `${LIST}/cs-1`;
const site = {
  id: "cs-1",
  name: "principal",
  siteKey: "gck_demo123",
  allowedHosts: ["app.example.com"],
  status: "active",
  hasGatewaySecret: true,
  secretGraceUntil: null,
  verifiedRate: 0.5,
  version: 2,
  createdAt: "2026-01-01T00:00:00.000Z",
  deletedAt: null,
  config: {
    widget: { mode: "invisible", providerRender: "host" },
    gateway: { provider: "turnstile", siteKey: "1x", failover: false },
    events: { storeClientIp: true, storeUserAgent: true },
  },
};
const event = (n: number, over: Record<string, unknown> = {}): Record<string, unknown> => ({
  id: `00000000-0000-4000-8000-00000000000${String(n)}`,
  ts: `2026-01-01T00:0${String(n)}:00.000Z`,
  outcome: "failed",
  kind: "pow",
  level: 1,
  action: "login",
  hostname: "app.example.com",
  browser: "firefox",
  os: "linux",
  interaction: null,
  interacted: null,
  solveMs: 1500,
  score: null,
  errorCode: "too_fast",
  ip: "203.0.113.9",
  userAgent: "Mozilla/5.0 (X11)",
  cid: "cid-abc",
  provider: "local",
  ...over,
});
const urlOf = (c: Call): URL => new URL(c.path, "https://x.example.com");
const lastOf = (calls: readonly Call[], prefix: string): URLSearchParams => {
  const last = calls.filter((c) => c.path.startsWith(prefix)).at(-1);
  return last === undefined ? new URLSearchParams() : urlOf(last).searchParams;
};

const handler: Handler = (c) => {
  if (c.method !== "GET") return undefined;
  if (c.path === SITE) return { status: 200, body: site };
  if (c.path.startsWith(`${SITE}/events/top`)) {
    return { status: 200, body: { by: "ip", items: [{ value: "203.0.113.9", count: 4 }] } };
  }
  if (c.path.startsWith(`${SITE}/events/export`)) return { status: 200, body: "id,ts" };
  if (c.path.startsWith(`${SITE}/events`)) {
    return { status: 200, body: { items: [event(2), event(1)], nextCursor: null, total: 2 } };
  }
  if (c.path.startsWith(LIST)) return page([site]);
  return undefined;
};

async function openTab(name: string): Promise<void> {
  await screen.findByLabelText("Bits mínimos");
  await userEvent.click(screen.getByRole("tab", { name }));
}

describe("listado de sitios", () => {
  it("muestra estado, proveedor y modo y filtra contra el servidor", async () => {
    const m = mount("/captcha", handler);
    const table = await screen.findByRole("table", { name: /Demo/ });
    expect(await within(table).findByText("Activo")).toHaveClass("gd-badge--success");
    expect(within(table).getByText("turnstile")).toBeInTheDocument();
    expect(within(table).getByText("invisible")).toBeInTheDocument();
    await userEvent.selectOptions(screen.getByLabelText("Proveedor"), "turnstile");
    await userEvent.type(screen.getByLabelText("Buscar por nombre o hostname"), "prin{Enter}");
    await waitFor(() => {
      const q = lastOf(m.calls, `${LIST}?`);
      expect(q.get("provider")).toBe("turnstile");
      expect(q.get("search")).toBe("prin");
    });
    await userEvent.click(screen.getByRole("button", { name: "Limpiar filtros" }));
    expect(screen.getByLabelText("Buscar por nombre o hostname")).toHaveValue("");
  });

  it("agrega hostnames como fichas, avisa el inválido y envía lo escrito sin agregar", async () => {
    const m = mount("/captcha", (c) =>
      c.method === "POST" ? { status: 201, body: { secret: "s" } } : handler(c),
    );
    await userEvent.type(await screen.findByLabelText("Nombre del sitio"), "web");
    const hosts = screen.getByRole("textbox", { name: /Hosts permitidos/ });
    await userEvent.type(hosts, "a.example.com{Enter}https://malo,");
    expect(screen.getByText(/no es un hostname válido/)).toBeInTheDocument();
    await userEvent.clear(hosts);
    await userEvent.type(hosts, "*.example.com");
    await userEvent.click(screen.getByRole("button", { name: /Crear sitio/ }));
    await waitFor(() => {
      expect(m.calls.find((c) => c.method === "POST")?.body).toEqual({
        name: "web",
        allowedHosts: ["a.example.com", "*.example.com"],
      });
    });
  });

  it("valida hostnames igual que el servidor", () => {
    for (const ok of ["localhost", "app.example.com", "*.example.com"]) {
      expect(isHostPattern(ok), ok).toBe(true);
    }
    for (const bad of ["*", "*.com", "a b", "https://a.com", "a.com/x", "-a.com"]) {
      expect(isHostPattern(bad), bad).toBe(false);
    }
  });
});

describe("resumen y eventos", () => {
  it("el resumen muestra los datos de solo lectura", async () => {
    mount("/captcha/cs-1/config", handler);
    await openTab("Resumen");
    const panel = screen.getByRole("tabpanel");
    expect(within(panel).getByText("Configuradas")).toBeInTheDocument();
    expect(within(panel).getByText("gck_demo123")).toBeInTheDocument();
    expect(within(panel).getByText("app.example.com")).toBeInTheDocument();
  });

  it("cuenta, abre la cadena del desafío y limpia los filtros", async () => {
    const m = mount("/captcha/cs-1/config", handler);
    await openTab("Eventos");
    expect(await screen.findByText("2 eventos")).toBeInTheDocument();
    expect(lastOf(m.calls, `${SITE}/events?`).get("withTotal")).toBe("true");
    const [first] = screen.getAllByRole("button", { name: /Ver la cadena del desafío/ });
    if (first === undefined) throw new Error("sin botón de cadena");
    await userEvent.click(first);
    const chain = await screen.findByRole("region", { name: "Cadena del desafío" });
    expect(within(chain).getAllByRole("listitem")).toHaveLength(2);
    expect(lastOf(m.calls, `${SITE}/events?`).get("cid")).toBe("cid-abc");
    await userEvent.click(screen.getByRole("button", { name: "Limpiar filtros" }));
    expect(screen.queryByRole("region", { name: "Cadena del desafío" })).not.toBeInTheDocument();
  });

  it("el período relativo y el personalizado viajan como from/to; exporta lo filtrado", async () => {
    const create = vi.fn(() => "blob:x");
    URL.createObjectURL = create;
    URL.revokeObjectURL = vi.fn();
    const m = mount("/captcha/cs-1/config", handler);
    await openTab("Eventos");
    expect(screen.queryByLabelText("Desde")).not.toBeInTheDocument();
    await userEvent.selectOptions(screen.getByLabelText("Período"), "custom");
    expect(screen.getByLabelText("Desde")).toBeInTheDocument();
    await userEvent.selectOptions(screen.getByLabelText("Período"), "24h");
    await userEvent.selectOptions(screen.getByLabelText("Proveedor"), "local");
    await userEvent.click(screen.getByRole("button", { name: "Exportar CSV" }));
    expect(await screen.findByText("Archivo descargado.")).toBeInTheDocument();
    const q = lastOf(m.calls, `${SITE}/events/export`);
    expect(q.get("format")).toBe("csv");
    expect(q.get("provider")).toBe("local");
    expect(q.get("from")).not.toBeNull();
    expect(q.get("limit")).toBeNull();
    expect(create).toHaveBeenCalledTimes(1);
  });

  it("los orígenes con más fallos filtran el log", async () => {
    const m = mount("/captcha/cs-1/config", handler);
    await openTab("Eventos");
    await userEvent.click(await screen.findByRole("button", { name: "Filtrar por 203.0.113.9" }));
    await waitFor(() => {
      const q = lastOf(m.calls, `${SITE}/events?`);
      expect(q.get("ip")).toBe("203.0.113.9");
      expect(q.get("outcome")).toBe("failed");
    });
    expect(lastOf(m.calls, `${SITE}/events/top`).get("by")).toBe("ip");
  });
});

describe("analytics con totales", () => {
  const bucket = (ts: string, issued: number) => ({ bucket: ts, issued, solved: 1 });

  it("usa los totales del servidor y agrupa por día en rangos largos", async () => {
    const parsed = metrics({ items: [bucket("2026-01-01T10:00:00.000Z", 2)], totals: {} });
    expect(parsed?.totals?.issued).toBe(0);
    const rows = groupByDay(
      summarize(
        metrics([bucket("2026-01-01T10:00:00.000Z", 2), bucket("2026-01-01T11:00:00.000Z", 3)])
          ?.items ?? [],
      ).rows,
    );
    expect(rows).toHaveLength(1);
    expect(rows[0]?.issued).toBe(5);

    const m = mount("/captcha/cs-1/config", (c) =>
      c.path.startsWith(`${SITE}/metrics`)
        ? {
            status: 200,
            body: {
              items: [bucket("2026-01-01T10:00:00.000Z", 2)],
              totals: { issued: 1234, solved: 617, invalid: 3 },
            },
          }
        : handler(c),
    );
    await openTab("Analytics");
    expect(await screen.findByText("1234")).toBeInTheDocument();
    expect(lastOf(m.calls, `${SITE}/metrics`).get("totals")).toBe("true");
    await userEvent.selectOptions(screen.getByLabelText("Rango"), "30d");
    expect(await screen.findByRole("table", { name: /Serie diaria/ })).toBeInTheDocument();
    await userEvent.selectOptions(screen.getByLabelText("Rango"), "custom");
    expect(screen.getByRole("status")).toHaveTextContent(/30 días como máximo/);
  });
});

describe("integración y apariencia", () => {
  it("la CSP suma los dominios del proveedor solo si se dibuja en la página", () => {
    const frame = cspSnippet("https://auth.example.com/");
    expect(frame).toContain("script-src 'self' https://auth.example.com;");
    expect(frame).not.toContain("challenges.cloudflare.com");
    const host = cspSnippet("https://auth.example.com", "turnstile");
    expect(host).toContain(
      "frame-src 'self' https://auth.example.com https://challenges.cloudflare.com;",
    );
    expect(cspSnippet("https://auth.example.com", "hcaptcha")).toContain("style-src");
  });

  it("la pestaña de integración refleja el sitio con proveedor en la página", async () => {
    mount("/captcha/cs-1/config", handler);
    await openTab("Integración");
    expect(screen.getByText(/providerRender: host/)).toBeInTheDocument();
    await userEvent.click(screen.getByRole("tab", { name: "Migrar desde Turnstile" }));
    expect(screen.getByRole("tabpanel", { name: "Migrar desde Turnstile" })).toHaveTextContent(
      "compat=turnstile",
    );
  });

  it("el selector de apariencia escribe data-gd-scheme y lo recuerda", async () => {
    mount("/captcha", handler);
    const select = await screen.findByLabelText("Apariencia");
    await userEvent.selectOptions(select, "dark");
    expect(document.documentElement.dataset.gdScheme).toBe("dark");
    expect(window.localStorage.getItem(SCHEME_STORAGE_KEY)).toBe("dark");
    await userEvent.selectOptions(select, "system");
    expect(document.documentElement.dataset.gdScheme).toBeUndefined();
    window.localStorage.setItem(SCHEME_STORAGE_KEY, "rosa");
    expect(readStoredScheme()).toBe("system");
  });

  it("un esquema fijado por el branding no se pisa", async () => {
    mount("/captcha", (c) =>
      c.path === "/v1/platform/branding"
        ? { status: 200, body: { colorScheme: "light" } }
        : handler(c),
    );
    const select = await screen.findByLabelText("Apariencia");
    await waitFor(() => {
      expect(select).toBeDisabled();
    });
    expect(document.documentElement.dataset.gdScheme).toBe("light");
    delete document.documentElement.dataset.gdScheme;
  });

  it("las etiquetas de estado eligen el tono y nunca dependen solo del color", () => {
    render(
      <I18nProvider>
        <Badge>uno</Badge>
        <StateBadge status="suspended" deletedAt={null} />
        <StateBadge status="active" deletedAt="2026-01-01T00:00:00.000Z" />
      </I18nProvider>,
    );
    expect(screen.getByText("uno")).toHaveClass("gd-badge--neutral");
    expect(screen.getByText("suspended")).toHaveClass("gd-badge--warning");
    expect(screen.getByText("eliminado")).toHaveClass("gd-badge--neutral");
  });
});
