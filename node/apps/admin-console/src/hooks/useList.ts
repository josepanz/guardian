// Listas paginadas por cursor. Patrón: hook de carga — la primera página al montar (y al cambiar
// `key`), "Cargar más" con el cursor opaco del servidor, `reload` tras una mutación.
import { useCallback, useEffect, useRef, useState } from "react";
import type { Page } from "../api/parse";
import { useSession } from "../state/session";

export interface ListState<T> {
  readonly items: readonly T[];
  readonly loading: boolean;
  readonly error: string | undefined;
  readonly hasMore: boolean;
  readonly more: () => void;
  readonly reload: () => void;
}

export function useList<T>(
  /** Se llama con el cursor (o `undefined` la primera vez); debe ser estable por `key`. */
  load: (cursor: string | undefined) => Promise<Page<T>>,
  key: string,
): ListState<T> {
  const { describe } = useSession();
  const [items, setItems] = useState<readonly T[]>([]);
  const [next, setNext] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | undefined>(undefined);
  const [tick, setTick] = useState(0);
  // El cursor va atado a la `key` con la que se obtuvo: al cambiar la key (filtros, "Incluir
  // eliminados") la carga parte de la primera página y reemplaza la lista, sin mezclar páginas viejas.
  const [pos, setPos] = useState<{ readonly key: string; readonly cursor: string | undefined }>({
    key,
    cursor: undefined,
  });
  // Estado derivado (patrón de React): si cambió la key, se olvida el cursor de la anterior para que
  // volver a ella tampoco retome una página vieja.
  if (pos.key !== key) setPos({ key, cursor: undefined });
  const cursor = pos.key === key ? pos.cursor : undefined;
  const [nextKey, setNextKey] = useState(key);

  // `load` cambia en cada render del padre: solo `key`, `tick` y `cursor` disparan la carga.
  const loadRef = useRef(load);
  useEffect(() => {
    loadRef.current = load;
  });

  useEffect(() => {
    let cancelled = false;
    loadRef
      .current(cursor)
      .then((p) => {
        if (cancelled) return;
        setItems((prev) => (cursor === undefined ? p.items : [...prev, ...p.items]));
        setNext(p.nextCursor);
        setNextKey(key);
        setError(undefined);
        setLoading(false);
      })
      .catch((e: unknown) => {
        if (cancelled) return;
        setError(describe(e));
        setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [key, tick, cursor, describe, loadRef]);

  const reload = useCallback(() => {
    setLoading(true);
    setPos({ key, cursor: undefined });
    setTick((n) => n + 1);
  }, [key]);
  // Un cursor de otra key (la carga nueva aún no llegó) no sirve para "Cargar más".
  const usableNext = nextKey === key ? next : null;
  const more = useCallback(() => {
    if (usableNext !== null) {
      setLoading(true);
      setPos({ key, cursor: usableNext });
    }
  }, [usableNext, key]);
  return { items, loading, error, hasMore: usableNext !== null, more, reload };
}
