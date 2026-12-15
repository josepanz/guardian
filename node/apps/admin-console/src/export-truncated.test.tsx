// El export avisa cuando se trunca por el tope de filas (aquí fijado en 2 para la prueba).
import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type * as Csv from "./export/csv";
import { mount, page } from "./test/harness";

vi.mock("./export/csv", async (original) => ({
  ...(await original<typeof Csv>()),
  MAX_EXPORT_ROWS: 2,
}));

const user = (n: number) => ({
  id: `u${String(n)}`,
  email: `u${String(n)}@example.com`,
  displayName: null,
  status: "active",
  emailVerified: true,
  lastLoginAt: null,
});

let clicks = 0;
beforeEach(() => {
  clicks = 0;
  URL.createObjectURL = vi.fn(() => "blob:test");
  URL.revokeObjectURL = vi.fn();
  vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => {
    clicks += 1;
  });
});
afterEach(() => {
  vi.restoreAllMocks();
});

describe("export truncado", () => {
  it("exporta el tope, avisa con role=status y sigue siendo usable", async () => {
    const u = userEvent.setup();
    mount("/users", (c) =>
      c.method === "GET" && c.path.includes("/users")
        ? c.path.includes("cursor=p2")
          ? page([user(3), user(4)])
          : page([user(1), user(2)], "p2")
        : undefined,
    );
    await u.click(await screen.findByRole("button", { name: "Exportar CSV" }));
    await waitFor(() => {
      expect(clicks).toBe(1);
    });
    const notice = await screen.findByText(/Se exportaron solo las primeras 2 filas \(tope de 2\)/);
    expect(notice).toHaveAttribute("role", "status");
    expect(screen.getByRole("button", { name: "Exportar CSV" })).toBeEnabled();
  });
});
