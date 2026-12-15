// Aviso informativo no urgente: `role="status"` (cortés, no interrumpe), siempre dentro de una
// región viva ya presente en el DOM. Complementa a `Alert` (errores, `role="alert"`).
import type { ReactNode } from "react";

export function Notice(props: { readonly children: ReactNode }) {
  return (
    <div aria-live="polite" aria-atomic="true" className="gd-alert-region">
      <p role="status" className="gd-notice">
        {props.children}
      </p>
    </div>
  );
}
