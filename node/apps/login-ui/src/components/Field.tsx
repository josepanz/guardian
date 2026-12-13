// Campo de formulario accesible: `<label htmlFor>` real, `aria-invalid` y descripción del error
// enlazada con `aria-describedby`. Sin placeholders como único rótulo.
import { useId, type InputHTMLAttributes, type Ref } from "react";

export function Field(
  props: {
    readonly label: string;
    readonly error?: string | undefined;
    readonly inputRef?: Ref<HTMLInputElement>;
  } & Omit<InputHTMLAttributes<HTMLInputElement>, "id" | "className">,
) {
  const { label, error, inputRef, ...input } = props;
  const id = useId();
  const errorId = `${id}-error`;
  return (
    <div className="gd-field">
      <label htmlFor={id}>{label}</label>
      <input
        className="gd-input"
        id={id}
        ref={inputRef}
        aria-invalid={error === undefined ? undefined : true}
        aria-describedby={error === undefined ? undefined : errorId}
        {...input}
      />
      {error !== undefined && (
        <span id={errorId} className="gd-field-error">
          {error}
        </span>
      )}
    </div>
  );
}
