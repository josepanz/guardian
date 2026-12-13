// Estado de una acción asíncrona para los hooks headless. Patrón: máquina de estados mínima
// (`idle` -> `busy` -> `done` | `error`); el error se reduce a `HeadlessError` (sin cuerpo del
// servidor) y un desmontaje no escribe estado.
import { useCallback, useEffect, useRef, useState } from "react";
import { HeadlessError } from "./client.js";

export type ActionStatus = "idle" | "busy" | "done" | "error";

export interface ActionState {
  readonly status: ActionStatus;
  readonly error: HeadlessError | undefined;
}

export function useAction(): ActionState & {
  readonly run: <T>(fn: () => Promise<T>) => Promise<T | undefined>;
} {
  const [state, setState] = useState<ActionState>({ status: "idle", error: undefined });
  const alive = useRef(true);
  useEffect(() => {
    alive.current = true;
    return () => {
      alive.current = false;
    };
  }, []);
  const run = useCallback(async <T>(fn: () => Promise<T>): Promise<T | undefined> => {
    setState({ status: "busy", error: undefined });
    try {
      const value = await fn();
      if (alive.current) setState({ status: "done", error: undefined });
      return value;
    } catch (e) {
      const error = e instanceof HeadlessError ? e : new HeadlessError(0);
      if (alive.current) setState({ status: "error", error });
      return undefined;
    }
  }, []);
  return { ...state, run };
}
