// Región viva para errores: el contenedor SIEMPRE está en el DOM con `aria-live="assertive"`
// (los lectores anuncian los cambios de contenido de una región ya existente de forma fiable) y
// `role="alert"` solo cuando hay un mensaje.
export function Alert(props: { readonly message: string | undefined }) {
  return (
    <div aria-live="assertive" aria-atomic="true" className="gd-alert-region">
      {props.message !== undefined && (
        <p role="alert" className="gd-alert">
          {props.message}
        </p>
      )}
    </div>
  );
}
