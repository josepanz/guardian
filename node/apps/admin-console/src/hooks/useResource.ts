// Lectura de un recurso por clave. Patrón: cache-aside mínimo — dos pantallas que piden la misma
// clave comparten la petición en vuelo (dedupe), la respuesta se reutiliza unos segundos y, cuando
// nadie la espera (cambió el filtro o se cerró la pantalla), se aborta. La caché vive por sesión de
// API: no se comparte entre instancias ni se escribe en el almacenamiento del navegador.
import { useCallback, useEffect, useRef, useState } from "react";
import { useSession } from "../state/session";

export const RESOURCE_TTL_MS = 5000;

interface Entry {
  readonly controller: AbortController;
  readonly promise: Promise<unknown>;
  subscribers: number;
  /** Momento de la respuesta; `undefined` mientras está en vuelo. */
  settledAt: number | undefined;
}

const caches = new WeakMap<object, Map<string, Entry>>();

function cacheOf(owner: object): Map<string, Entry> {
  let cache = caches.get(owner);
  if (cache === undefined) {
    cache = new Map();
    caches.set(owner, cache);
  }
  return cache;
}

function acquire(
  cache: Map<string, Entry>,
  key: string,
  load: (signal: AbortSignal) => Promise<unknown>,
): Entry {
  const found = cache.get(key);
  if (
    found !== undefined &&
    !found.controller.signal.aborted &&
    (found.settledAt === undefined || Date.now() - found.settledAt < RESOURCE_TTL_MS)
  ) {
    return found;
  }
  const controller = new AbortController();
  const entry: Entry = {
    controller,
    promise: load(controller.signal),
    subscribers: 0,
    settledAt: undefined,
  };
  cache.set(key, entry);
  entry.promise.then(
    () => {
      entry.settledAt = Date.now();
    },
    () => {
      // Un error no se cachea: el próximo intento vuelve a pedir.
      if (cache.get(key) === entry) cache.delete(key);
    },
  );
  return entry;
}

export interface Resource<T> {
  /** Datos de la clave actual; `undefined` mientras cargan (nunca los de otra clave). */
  readonly data: T | undefined;
  readonly error: string | undefined;
  readonly loading: boolean;
  readonly reload: () => void;
}

export function useResource<T>(
  key: string,
  load: (signal: AbortSignal) => Promise<T>,
): Resource<T> {
  const { api, describe } = useSession();
  const [tick, setTick] = useState(0);
  const [result, setResult] = useState<
    | { readonly key: string; readonly data: T | undefined; readonly error: string | undefined }
    | undefined
  >(undefined);
  // `load` cambia en cada render: solo `key` y `tick` disparan la carga.
  const loadRef = useRef(load);
  useEffect(() => {
    loadRef.current = load;
  });

  useEffect(() => {
    let cancelled = false;
    const cache = cacheOf(api);
    const entry = acquire(cache, key, (signal) => loadRef.current(signal));
    entry.subscribers += 1;
    entry.promise.then(
      (data) => {
        if (!cancelled) setResult({ key, data: data as T, error: undefined });
      },
      (e: unknown) => {
        if (!cancelled) setResult({ key, data: undefined, error: describe(e) });
      },
    );
    return () => {
      cancelled = true;
      entry.subscribers -= 1;
      // Se difiere: en modo estricto el efecto se desmonta y vuelve a montar en el acto.
      queueMicrotask(() => {
        if (entry.subscribers > 0 || entry.settledAt !== undefined) return;
        entry.controller.abort();
        if (cache.get(key) === entry) cache.delete(key);
      });
    };
  }, [api, key, tick, describe]);

  const reload = useCallback(() => {
    cacheOf(api).delete(key);
    setResult(undefined);
    setTick((n) => n + 1);
  }, [api, key]);
  const current = result?.key === key ? result : undefined;
  return {
    data: current?.data,
    error: current?.error,
    loading: current === undefined,
    reload,
  };
}
