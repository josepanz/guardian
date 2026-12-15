// Pestañas accesibles (patrón WAI-ARIA tabs): `tablist` con flechas, Inicio y Fin; solo el panel
// activo se monta (cada panel carga sus datos al mostrarse). Sin estilos en línea.
import { useId, useRef, type KeyboardEvent, type ReactNode } from "react";

export interface TabItem {
  readonly id: string;
  readonly label: string;
  readonly content: ReactNode;
}

export function Tabs(props: {
  readonly label: string;
  readonly tabs: readonly TabItem[];
  readonly active: string;
  readonly onChange: (id: string) => void;
}) {
  const base = useId();
  const refs = useRef<Record<string, HTMLButtonElement | null>>({});
  const index = Math.max(
    0,
    props.tabs.findIndex((t) => t.id === props.active),
  );

  function move(to: number): void {
    const next = props.tabs[(to + props.tabs.length) % props.tabs.length];
    if (next === undefined) return;
    props.onChange(next.id);
    refs.current[next.id]?.focus();
  }

  function onKey(e: KeyboardEvent<HTMLButtonElement>): void {
    if (e.key === "ArrowRight") move(index + 1);
    else if (e.key === "ArrowLeft") move(index - 1);
    else if (e.key === "Home") move(0);
    else if (e.key === "End") move(props.tabs.length - 1);
    else return;
    e.preventDefault();
  }

  const current = props.tabs[index];
  return (
    <>
      <div role="tablist" aria-label={props.label} className="gd-tabs">
        {props.tabs.map((tab) => {
          const selected = tab.id === current?.id;
          return (
            <button
              key={tab.id}
              ref={(el) => {
                refs.current[tab.id] = el;
              }}
              type="button"
              role="tab"
              id={`${base}-${tab.id}-tab`}
              aria-selected={selected}
              aria-controls={`${base}-${tab.id}-panel`}
              tabIndex={selected ? 0 : -1}
              className={selected ? "gd-tab gd-tab--active" : "gd-tab"}
              onClick={() => {
                props.onChange(tab.id);
              }}
              onKeyDown={onKey}
            >
              {tab.label}
            </button>
          );
        })}
      </div>
      {current !== undefined && (
        <div
          role="tabpanel"
          id={`${base}-${current.id}-panel`}
          aria-labelledby={`${base}-${current.id}-tab`}
        >
          {current.content}
        </div>
      )}
    </>
  );
}
