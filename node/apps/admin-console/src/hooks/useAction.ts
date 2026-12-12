// Ejecuta una mutación con estado de ocupado y mensaje de error. Patrón: hook de acción — un
// step-up o una sesión perdida no son un error de pantalla: los atiende la sesión (aviso global).
import { useCallback, useState } from "react";
import { useSession } from "../state/session";

export interface Action {
  readonly busy: boolean;
  readonly error: string | undefined;
  readonly notice: string | undefined;
  /**
   * Corre `fn`; devuelve `true` si terminó sin error. El aviso es lo que `fn` devuelve (p. ej.
   * "queda pendiente de aprobación") o, si no devuelve nada, `done`.
   */
  readonly run: (fn: () => Promise<unknown>, done?: string) => Promise<boolean>;
  readonly reset: () => void;
}

export function useAction(): Action {
  const { describe } = useSession();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | undefined>(undefined);
  const [notice, setNotice] = useState<string | undefined>(undefined);
  const run = useCallback(
    async (fn: () => Promise<unknown>, done?: string): Promise<boolean> => {
      setBusy(true);
      setError(undefined);
      setNotice(undefined);
      try {
        const message = await fn();
        setNotice(typeof message === "string" ? message : done);
        return true;
      } catch (e) {
        setError(describe(e));
        return false;
      } finally {
        setBusy(false);
      }
    },
    [describe],
  );
  const reset = useCallback(() => {
    setError(undefined);
    setNotice(undefined);
  }, []);
  return { busy, error, notice, run, reset };
}
