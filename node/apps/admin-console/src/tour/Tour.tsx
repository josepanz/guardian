// Tutorial guiado accesible, sin dependencias. Un overlay con "foco" resaltado sobre el elemento
// `data-tour="..."` del paso y un popover anclado a él. Reglas:
//  - teclado: Esc cierra, ←/→ navegan, Enter avanza si el foco está en el popover (no en un botón),
//    Tab queda dentro del popover (el resto de la página no recibe foco mientras dura);
//  - foco: al abrir y en cada paso el foco va al popover (los lectores anuncian título y texto) y al
//    cerrar vuelve a donde estaba; el contador "Paso n de m" es una región `aria-live`;
//  - omite los pasos cuyo elemento no está en pantalla (permiso, panel cerrado, lista vacía);
//  - Esc se atiende en captura y no se propaga: cerrar el tutorial no cierra un diálogo que haya
//    debajo, y el auto-arranque no se superpone a un diálogo ya abierto;
//  - auto-arranque solo la primera vez por pantalla (flag booleano en `tour-storage`); el botón "Ver
//    tutorial" lo relanza siempre;
//  - CSP: sin estilos en línea — la posición se escribe por CSSOM como variables CSS
//    (`element.style.setProperty`), que las reglas `.gd-tour-*` de styles.css consumen.
import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useId,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from "react";
import { useI18n } from "../i18n/I18nProvider";
import { hasSeenTour, markTourSeen } from "./tour-storage";
import { TOURS, type TourId, type TourStep } from "./tours";

interface Host {
  readonly active: string | undefined;
  /** Toma el turno (síncrono: dos tutoriales que montan a la vez no se pisan); `false` si está ocupado. */
  readonly claim: (id: string) => boolean;
  readonly release: (id: string) => void;
}

const HostContext = createContext<Host | undefined>(undefined);

/** Garantiza que haya un solo tutorial activo a la vez. */
export function TourProvider(props: { readonly children: ReactNode }) {
  const [active, setActive] = useState<string | undefined>(undefined);
  const current = useRef<string | undefined>(undefined);
  // `claim` y `release` son estables: los efectos de limpieza de cada Tour dependen de ellos.
  const claim = useCallback((id: string): boolean => {
    if (current.current !== undefined) return false;
    current.current = id;
    setActive(id);
    return true;
  }, []);
  const release = useCallback((id: string): void => {
    if (current.current !== id) return;
    current.current = undefined;
    setActive(undefined);
  }, []);
  const value = useMemo<Host>(() => ({ active, claim, release }), [active, claim, release]);
  return <HostContext.Provider value={value}>{props.children}</HostContext.Provider>;
}

function useHost(): Host {
  const host = useContext(HostContext);
  if (host === undefined) throw new Error("Tour requiere <TourProvider>");
  return host;
}

const selector = (target: string): string => `[data-tour="${target}"]`;
const targetOf = (step: TourStep): HTMLElement | null =>
  document.querySelector<HTMLElement>(selector(step.target));
const FOCUSABLE =
  "button:not([disabled]), a[href], input:not([disabled]), [tabindex]:not([tabindex='-1'])";
const GAP = 12;
const MARGIN = 8;

/** Hay un diálogo modal ya abierto (el auto-arranque no se superpone a él). */
const dialogOpen = (): boolean =>
  document.querySelector("dialog[open], [role='dialog'][aria-modal='true']") !== null;

export function Tour(props: {
  readonly id: TourId;
  /** `false` mientras la pantalla todavía arma sus datos: pospone el auto-arranque. */
  readonly ready?: boolean;
}) {
  const { id } = props;
  const { t } = useI18n();
  const { active, claim, release } = useHost();
  const autoDone = useRef(false);
  const launcher = useRef<HTMLButtonElement>(null);
  const returnTo = useRef<HTMLElement | null>(null);
  const running = active === id;
  // Los pasos disponibles se calculan al arrancar (el elemento tiene que estar en pantalla).
  const steps = useMemo(
    () => (running ? TOURS[id].filter((s) => targetOf(s) !== null) : []),
    [running, id],
  );

  const start = useCallback(
    (auto: boolean) => {
      if (active !== undefined) return;
      if (auto && (autoDone.current || dialogOpen())) return;
      const available = TOURS[id].filter((s) => targetOf(s) !== null);
      if (available.length === 0) return;
      const focused = document.activeElement;
      const restore =
        focused instanceof HTMLElement && focused !== document.body ? focused : launcher.current;
      if (!claim(id)) return;
      if (auto) autoDone.current = true; // un solo auto-arranque por montaje (aunque no se pueda guardar el flag)
      returnTo.current = restore;
    },
    [active, id, claim],
  );

  // Auto-arranque de la primera vez. Si otro tutorial está activo (o hay un diálogo abierto) espera:
  // `start` cambia cuando el anfitrión queda libre y el efecto vuelve a intentarlo.
  useEffect(() => {
    if (props.ready !== false && !hasSeenTour(id)) start(true);
  }, [props.ready, id, start]);

  // Si la pantalla se desmonta con el tutorial abierto, se libera el anfitrión (sin marcarlo visto).
  useEffect(
    () => () => {
      autoDone.current = false;
      release(id);
    },
    [id, release],
  );

  const close = useCallback(() => {
    markTourSeen(id);
    release(id);
    const to = returnTo.current;
    const back = to?.isConnected === true ? to : launcher.current;
    // El foco vuelve después de que el overlay se desmonte.
    queueMicrotask(() => {
      back?.focus();
    });
  }, [id, release]);

  return (
    <>
      <button
        ref={launcher}
        type="button"
        className="gd-button gd-button--secondary"
        onClick={() => {
          start(false);
        }}
      >
        {t("tour.start")}
      </button>
      {running && steps.length > 0 && <TourOverlay key={id} steps={steps} onClose={close} />}
    </>
  );
}

function TourOverlay(props: { readonly steps: readonly TourStep[]; readonly onClose: () => void }) {
  const { steps, onClose } = props;
  const [index, onIndex] = useState(0);
  const { t } = useI18n();
  const base = useId();
  const popover = useRef<HTMLDivElement>(null);
  const spot = useRef<HTMLDivElement>(null);
  const step = steps[index];
  const last = index === steps.length - 1;

  const go = useCallback(
    (to: number) => {
      if (to < 0) return;
      if (to >= steps.length) onClose();
      else onIndex(to);
    },
    [steps.length, onIndex, onClose],
  );

  // Coloca el foco resaltado y el popover junto al elemento (variables CSS por CSSOM).
  const place = useCallback(() => {
    const el = step === undefined ? null : targetOf(step);
    const pop = popover.current;
    const ring = spot.current;
    if (el === null || pop === null || ring === null) return;
    const r = el.getBoundingClientRect();
    ring.style.setProperty("--gd-tour-spot-top", `${String(r.top - 4)}px`);
    ring.style.setProperty("--gd-tour-spot-left", `${String(r.left - 4)}px`);
    ring.style.setProperty("--gd-tour-spot-width", `${String(r.width + 8)}px`);
    ring.style.setProperty("--gd-tour-spot-height", `${String(r.height + 8)}px`);
    const below = r.bottom + GAP + pop.offsetHeight <= window.innerHeight;
    const top = below ? r.bottom + GAP : Math.max(MARGIN, r.top - GAP - pop.offsetHeight);
    const left = Math.min(
      Math.max(MARGIN, r.left),
      Math.max(MARGIN, window.innerWidth - pop.offsetWidth - MARGIN),
    );
    pop.style.setProperty("--gd-tour-top", `${String(top)}px`);
    pop.style.setProperty("--gd-tour-left", `${String(left)}px`);
  }, [step]);

  useLayoutEffect(() => {
    if (step === undefined) return undefined;
    const el = targetOf(step);
    if (el === null) {
      // El elemento desapareció desde que arrancó el tutorial: se omite el paso.
      queueMicrotask(() => {
        go(index + 1);
      });
      return undefined;
    }
    if (typeof el.scrollIntoView === "function") el.scrollIntoView({ block: "center" });
    place();
    popover.current?.focus();
    window.addEventListener("resize", place);
    window.addEventListener("scroll", place, true);
    return () => {
      window.removeEventListener("resize", place);
      window.removeEventListener("scroll", place, true);
    };
  }, [step, index, go, place]);

  useEffect(() => {
    const onKey = (e: KeyboardEvent): void => {
      const pop = popover.current;
      if (e.key === "Escape") {
        e.preventDefault();
        e.stopImmediatePropagation(); // no cierra un diálogo que esté debajo
        onClose();
      } else if (e.key === "ArrowRight") {
        e.preventDefault();
        go(index + 1);
      } else if (e.key === "ArrowLeft") {
        e.preventDefault();
        go(index - 1);
      } else if (e.key === "Enter" && e.target === pop) {
        e.preventDefault();
        go(index + 1);
      } else if (e.key === "Tab" && pop !== null) {
        const items = [...pop.querySelectorAll<HTMLElement>(FOCUSABLE)];
        const first = items[0];
        const final = items[items.length - 1];
        const at = document.activeElement;
        if (first === undefined || final === undefined) return;
        if (e.shiftKey && (at === first || at === pop)) {
          e.preventDefault();
          final.focus();
        } else if (!e.shiftKey && at === final) {
          e.preventDefault();
          first.focus();
        } else if (!pop.contains(at)) {
          e.preventDefault();
          first.focus();
        }
      }
    };
    document.addEventListener("keydown", onKey, true);
    return () => {
      document.removeEventListener("keydown", onKey, true);
    };
  }, [index, go, onClose]);

  if (step === undefined) return null;
  return (
    <>
      <div className="gd-tour-overlay" aria-hidden="true" />
      <div ref={spot} className="gd-tour-spot" aria-hidden="true" />
      <div
        ref={popover}
        className="gd-tour-popover"
        role="dialog"
        aria-modal="true"
        aria-labelledby={`${base}-title`}
        aria-describedby={`${base}-body`}
        tabIndex={-1}
      >
        <p className="gd-tour-progress" aria-live="polite">
          {t("tour.progress", { n: index + 1, total: steps.length })}
        </p>
        <h2 id={`${base}-title`} className="gd-tour-title">
          {t(step.title)}
        </h2>
        <p id={`${base}-body`}>{t(step.body)}</p>
        <div className="gd-actions">
          {index > 0 && (
            <button
              type="button"
              className="gd-button gd-button--secondary"
              onClick={() => {
                go(index - 1);
              }}
            >
              {t("tour.prev")}
            </button>
          )}
          <button
            type="button"
            className="gd-button"
            onClick={() => {
              go(index + 1);
            }}
          >
            {last ? t("tour.finish") : t("tour.next")}
          </button>
          {!last && (
            <button type="button" className="gd-button gd-button--secondary" onClick={onClose}>
              {t("tour.skip")}
            </button>
          )}
        </div>
      </div>
    </>
  );
}
