import { act, renderHook, waitFor } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import type { Page } from "../api/parse";
import { useList } from "./useList";

// `describe` estable, como el de la sesión real (si cambiara en cada render, el efecto se repetiría).
const session = { describe: (e: unknown) => String(e) };
vi.mock("../state/session", () => ({
  useSession: () => session,
}));

/** Servidor falso: dos páginas por key ("a" o "b"). */
function loader(key: string) {
  return (cursor: string | undefined): Promise<Page<string>> =>
    Promise.resolve(
      cursor === undefined
        ? { items: [`${key}1`, `${key}2`], nextCursor: `${key}-c2` }
        : { items: [`${key}3`], nextCursor: null },
    );
}

describe("useList", () => {
  it("al cambiar la key reemplaza la lista desde la primera página (sin mezclar ni duplicar)", async () => {
    const { result, rerender } = renderHook(({ k }) => useList(loader(k), k), {
      initialProps: { k: "a" },
    });
    await waitFor(() => {
      expect(result.current.items).toEqual(["a1", "a2"]);
    });
    act(() => {
      result.current.more();
    });
    await waitFor(() => {
      expect(result.current.items).toEqual(["a1", "a2", "a3"]);
    });

    rerender({ k: "b" });
    await waitFor(() => {
      expect(result.current.items).toEqual(["b1", "b2"]);
    });
    expect(result.current.hasMore).toBe(true);

    // volver a la key anterior no retoma su cursor viejo
    rerender({ k: "a" });
    await waitFor(() => {
      expect(result.current.items).toEqual(["a1", "a2"]);
    });
  });
});
