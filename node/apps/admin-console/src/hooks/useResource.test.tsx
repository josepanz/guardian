// `useResource`: comparte la petición en vuelo, aborta cuando nadie la espera y no cachea errores.
import { render, screen, waitFor } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { ApiError, ConsoleApi } from "../api/http";
import { I18nProvider } from "../i18n/I18nProvider";
import { SessionProvider } from "../state/session";
import { meBody } from "../test/harness";
import { useResource } from "./useResource";

type Load = (signal: AbortSignal) => Promise<string>;

function Probe(props: { readonly k: string; readonly load: Load }) {
  const r = useResource(props.k, props.load);
  return <p>{r.error ?? r.data ?? "cargando"}</p>;
}

const api = new ConsoleApi(() =>
  Promise.resolve(
    new Response(JSON.stringify(meBody()), { headers: { "Content-Type": "application/json" } }),
  ),
);
const wrap = (children: React.ReactNode) => (
  <I18nProvider>
    <SessionProvider api={api} clientId="c" go={() => undefined} loginFailed={false}>
      {children}
    </SessionProvider>
  </I18nProvider>
);

describe("useResource", () => {
  it("dos lectores de la misma clave comparten una sola petición", async () => {
    const load = vi.fn<Load>(() => Promise.resolve("dato"));
    render(
      wrap(
        <>
          <Probe k="compartida" load={load} />
          <Probe k="compartida" load={load} />
        </>,
      ),
    );
    await waitFor(() => {
      expect(screen.getAllByText("dato")).toHaveLength(2);
    });
    expect(load).toHaveBeenCalledTimes(1);
  });

  it("aborta la petición que ya nadie espera", async () => {
    let signal: AbortSignal | undefined;
    const load: Load = (s) => {
      signal = s;
      return new Promise<string>(() => undefined);
    };
    const view = render(wrap(<Probe k="lenta" load={load} />));
    await screen.findByText("cargando");
    await waitFor(() => {
      expect(signal).toBeDefined();
    });
    view.unmount();
    await waitFor(() => {
      expect(signal?.aborted).toBe(true);
    });
  });

  it("un error se informa y no queda cacheado", async () => {
    const load = vi.fn<Load>(() => Promise.reject(new ApiError(500)));
    const first = render(wrap(<Probe k="falla" load={load} />));
    await waitFor(() => {
      expect(screen.queryByText("cargando")).not.toBeInTheDocument();
    });
    first.unmount();
    render(wrap(<Probe k="falla" load={load} />));
    await waitFor(() => {
      expect(load).toHaveBeenCalledTimes(2);
    });
  });
});
