// Campo señuelo: fuera de la pantalla, fuera del orden de tabulación y oculto a los lectores. Una
// persona lo deja vacío; si llega con valor, el servidor (`AUTH_HONEYPOT_FIELD=website`) trata el
// envío como una falla genérica.
export const HONEYPOT_FIELD = "website";

export function Honeypot() {
  return (
    <div className="gd-hp" aria-hidden="true">
      <input type="text" name={HONEYPOT_FIELD} tabIndex={-1} autoComplete="off" defaultValue="" />
    </div>
  );
}

/** Valor del señuelo en el formulario (`undefined` si está vacío: no se envía). */
export function honeypotValue(form: FormData): string | undefined {
  const value = form.get(HONEYPOT_FIELD);
  return typeof value === "string" && value !== "" ? value : undefined;
}
