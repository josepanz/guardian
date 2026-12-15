// Exportar a CSV (jsdom): usuarios, roles, API clients y auditoría. Se exporta lo filtrado, iterando
// páginas; el archivo lleva BOM, protege fórmulas y no incluye secretos ni hashes.
import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { mount, page, type Handler } from "./test/harness";

let saved: { name: string; text: string }[] = [];

class FakeBlob {
  constructor(
    readonly parts: readonly string[],
    readonly options?: BlobPropertyBag,
  ) {}
}

beforeEach(() => {
  saved = [];
  let pending = "";
  vi.stubGlobal("Blob", FakeBlob);
  URL.createObjectURL = vi.fn((blob: Blob | MediaSource) => {
    pending = (blob as unknown as FakeBlob).parts.join("");
    return "blob:test";
  });
  URL.revokeObjectURL = vi.fn();
  vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(function (
    this: HTMLAnchorElement,
  ) {
    saved.push({ name: this.download, text: pending });
  });
});
afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

const download = async (): Promise<{ name: string; text: string }> => {
  await waitFor(() => {
    expect(saved).toHaveLength(1);
  });
  return saved[0] ?? { name: "", text: "" };
};

const user = (n: number, extra: Record<string, unknown> = {}) => ({
  id: `u${String(n)}`,
  email: `u${String(n)}@example.com`,
  displayName: `Nombre ${String(n)}`,
  status: "active",
  emailVerified: true,
  lastLoginAt: null,
  ...extra,
});

describe("exportar usuarios", () => {
  it("itera las páginas con el cursor, respeta los filtros y arma un CSV seguro con BOM", async () => {
    const u = userEvent.setup();
    const calls: string[] = [];
    const handler: Handler = (c) => {
      if (c.method !== "GET" || !c.path.includes("/users")) return undefined;
      calls.push(c.path);
      return c.path.includes("cursor=p2")
        ? page([user(3, { displayName: '=HYPERLINK("http://x")' })])
        : page([user(1), user(2, { displayName: "@cmd" })], "p2");
    };
    mount("/users", handler);
    await screen.findByText("u1@example.com");
    await u.click(screen.getByRole("checkbox", { name: /Incluir eliminados/ }));
    calls.length = 0;
    await u.click(await screen.findByRole("button", { name: "Exportar CSV" }));
    const file = await download();
    expect(file.name).toMatch(/^users-\d{4}-\d{2}-\d{2}\.csv$/);
    // Mismo filtro que la lista (incluir eliminados) y segunda página por cursor.
    expect(calls.some((p) => p.includes("includeDeleted=true"))).toBe(true);
    expect(calls.some((p) => p.includes("cursor=p2"))).toBe(true);
    expect(file.text.startsWith("﻿")).toBe(true);
    const lines = file.text.slice(1).split("\r\n");
    expect(lines[0]).toBe("Correo,Nombre,Estado,Correo verificado,Último ingreso");
    expect(lines[1]).toBe("u1@example.com,Nombre 1,active,true,");
    expect(lines[2]).toBe("u2@example.com,'@cmd,active,true,");
    expect(lines[3]).toBe(`u3@example.com,"'=HYPERLINK(""http://x"")",active,true,`);
    expect(await screen.findByText("Exportación lista: 3 filas.")).toBeInTheDocument();
  });

  it("sin permiso de lectura de usuarios la pantalla ni se ofrece (no hay botón)", async () => {
    mount("/users", () => page([]), { permissions: ["roles:read"] });
    expect(await screen.findByText(/No tenés permiso/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Exportar CSV" })).not.toBeInTheDocument();
  });
});

describe("exportar roles y API clients", () => {
  it("roles: incluye permisos y no tiene nada oculto", async () => {
    const u = userEvent.setup();
    mount("/roles", (c) =>
      c.method === "GET"
        ? page([
            {
              id: "r1",
              name: "soporte",
              description: null,
              system: false,
              privileged: true,
              permissions: ["users:read", "roles:read"],
              status: "active",
            },
          ])
        : undefined,
    );
    await u.click(await screen.findByRole("button", { name: "Exportar CSV" }));
    const file = await download();
    const lines = file.text.slice(1).split("\r\n");
    expect(lines[0]).toBe("Nombre,Descripción,Tipo,Permisos,Estado");
    expect(lines[1]).toContain("soporte,,");
    expect(lines[1]).toContain("users:read roles:read");
  });

  it("API clients: solo metadatos públicos, nunca secretos ni hashes", async () => {
    const u = userEvent.setup();
    mount("/clients", (c) =>
      c.method === "GET" && c.path.includes("/api-clients")
        ? page([
            {
              id: "a1",
              clientId: "gc_abc",
              name: "erp",
              consumerId: "c1",
              profile: null,
              allowedAuthModes: ["api_key"],
              scopes: ["reports:read"],
              allowedIps: [],
              rateLimitPerMinute: 60,
              burst: 10,
              expiresAt: null,
              status: "active",
              statusReason: null,
              lastUsedAt: null,
              secret: "gcs1_NO_DEBE_SALIR",
              secretHash: "hash-NO",
            },
          ])
        : c.method === "GET"
          ? page([])
          : undefined,
    );
    await u.click(await screen.findByRole("button", { name: "Exportar CSV" }));
    const file = await download();
    expect(file.text).toContain("gc_abc");
    expect(file.text).toContain("reports:read");
    expect(file.text).not.toMatch(/NO_DEBE_SALIR|hash-NO|gcs1_/);
  });
});

describe("exportar auditoría", () => {
  it("eventos: sin el hash de la cadena; con los filtros aplicados", async () => {
    const u = userEvent.setup();
    const calls: string[] = [];
    mount("/audit", (c) => {
      if (c.method === "GET" && c.path.includes("/audit?")) {
        calls.push(c.path);
        return {
          status: 200,
          body: {
            items: [
              {
                seq: 7,
                at: "2026-03-01T10:00:00Z",
                actor: "user:abc",
                action: "login",
                resource: "client:x",
                outcome: "failure",
                reason: "=bad",
                hash: "HASH_DE_LA_CADENA",
                code: "AUTH_LOGIN_FAILED",
                name: "Login fallido",
                description: "d",
                traceId: null,
                dataChanges: [],
              },
            ],
            nextBefore: null,
          },
        };
      }
      return undefined;
    });
    await screen.findByText("AUTH_LOGIN_FAILED");
    await u.click(screen.getByRole("button", { name: "Exportar CSV" }));
    const file = await download();
    expect(file.text).not.toContain("HASH_DE_LA_CADENA");
    expect(file.text).toContain("'=bad");
    expect(file.text).toContain("AUTH_LOGIN_FAILED");
  });

  it("auditoría de datos: solo metadatos y columnas cambiadas, sin el antes y el después", async () => {
    const u = userEvent.setup();
    mount("/data-audit", (c) =>
      c.method === "GET" && c.path.includes("/data-audit")
        ? {
            status: 200,
            body: {
              items: [
                {
                  seq: 3,
                  at: "2026-03-01T10:00:00Z",
                  table: "user",
                  recordId: "r-1",
                  recordPublicId: "pub1",
                  operation: "update",
                  version: 2,
                  changedColumns: ["display_name"],
                  oldData: { display_name: "VIEJO_VALOR" },
                  newData: { display_name: "NUEVO_VALOR" },
                  actor: "user:a",
                  reason: null,
                  traceId: null,
                },
              ],
              nextBefore: null,
            },
          }
        : undefined,
    );
    await screen.findByText("pub1");
    await u.click(screen.getByRole("button", { name: "Exportar CSV" }));
    const file = await download();
    expect(file.text).toContain("display_name");
    expect(file.text).not.toMatch(/VIEJO_VALOR|NUEVO_VALOR/);
  });
});
