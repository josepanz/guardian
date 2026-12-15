// Ayuda contextual junto a un campo: un botón "i" (patrón disclosure accesible) que muestra un texto
// corto. Teclado: Enter o Espacio lo abren y cierran, Esc lo cierra y devuelve el foco al botón; el
// foco sale del botón y se cierra solo (clic afuera o Tab). El texto se muestra siempre como texto.
// Sin estilos en línea: la posición es CSS (`.gd-infotip` relativo, el texto absoluto debajo).
import { useEffect, useId, useRef, useState } from "react";
import { useI18n } from "../i18n/I18nProvider";

export function InfoTip(props: {
  /** Nombre del campo o concepto al que ayuda (para el rótulo accesible del botón). */
  readonly label: string;
  /** El texto de ayuda, ya traducido. */
  readonly text: string;
}) {
  const { t } = useI18n();
  const id = useId();
  const [open, setOpen] = useState(false);
  const root = useRef<HTMLSpanElement>(null);
  const button = useRef<HTMLButtonElement>(null);

  // Abierto: Esc lo cierra (y no se propaga), y un clic o el foco fuera de él lo cierran.
  useEffect(() => {
    if (!open) return undefined;
    const outside = (e: Event): void => {
      if (e.target instanceof Node && root.current?.contains(e.target) !== true) setOpen(false);
    };
    // El foco sale del control (Tab, o a ninguna parte): se cierra.
    const leave = (e: FocusEvent): void => {
      const inside = (n: EventTarget | null): boolean =>
        n instanceof Node && root.current?.contains(n) === true;
      if (inside(e.target) && !inside(e.relatedTarget)) setOpen(false);
    };
    const escape = (e: KeyboardEvent): void => {
      if (e.key !== "Escape") return;
      e.stopPropagation();
      setOpen(false);
      button.current?.focus();
    };
    document.addEventListener("mousedown", outside);
    document.addEventListener("focusin", outside);
    document.addEventListener("focusout", leave);
    document.addEventListener("keydown", escape);
    return () => {
      document.removeEventListener("mousedown", outside);
      document.removeEventListener("focusin", outside);
      document.removeEventListener("focusout", leave);
      document.removeEventListener("keydown", escape);
    };
  }, [open]);

  return (
    <span ref={root} className="gd-infotip">
      <button
        ref={button}
        type="button"
        className="gd-infotip-button"
        aria-label={t("help.about", { field: props.label })}
        aria-expanded={open}
        aria-controls={open ? id : undefined}
        onClick={() => {
          setOpen((v) => !v);
        }}
      >
        <span aria-hidden="true">i</span>
      </button>
      {open && (
        <span id={id} role="note" className="gd-infotip-text">
          {props.text}
        </span>
      )}
    </span>
  );
}
