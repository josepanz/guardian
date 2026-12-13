// Formulario de un código de un solo uso (TOTP, OTP o recuperación). Accesibilidad: campo con
// `<label>`, `autoComplete="one-time-code"`, teclado numérico cuando el código es numérico y el
// error en la región viva del padre.
import { useEffect, useRef, useState, type SyntheticEvent } from "react";
import { Field } from "../components/Field";

export function CodeForm(props: {
  readonly label: string;
  readonly hint?: string;
  readonly submitLabel: string;
  readonly busyLabel: string;
  readonly numeric: boolean;
  readonly busy: boolean;
  readonly onSubmit: (code: string) => void;
}) {
  const input = useRef<HTMLInputElement>(null);
  const [value, setValue] = useState("");
  useEffect(() => {
    input.current?.focus();
  }, []);
  function submit(event: SyntheticEvent<HTMLFormElement>): void {
    event.preventDefault();
    const code = value.trim();
    if (code !== "") props.onSubmit(code);
  }
  return (
    <form onSubmit={submit} noValidate aria-busy={props.busy}>
      <Field
        inputRef={input}
        label={props.label}
        name="code"
        value={value}
        onChange={(e) => {
          setValue(e.target.value);
        }}
        autoComplete="one-time-code"
        inputMode={props.numeric ? "numeric" : "text"}
        spellCheck={false}
        maxLength={32}
        required
      />
      {props.hint !== undefined && <p className="gd-hint">{props.hint}</p>}
      <button className="gd-button" type="submit" disabled={props.busy}>
        {props.busy ? props.busyLabel : props.submitLabel}
      </button>
    </form>
  );
}
