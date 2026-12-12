// Ranura del captcha. TODO(oleada 9): montar acá el widget de `@josepanz/guardian-captcha-widget`
// en login, registro y reset, y enviar el token de un solo uso (GCT-1) junto con el formulario.
// Hoy no renderiza nada visible: solo reserva el punto de integración (`data-captcha-slot`).
export function CaptchaSlot(props: { readonly action: "login" | "register" | "reset" }) {
  return <div data-captcha-slot={props.action} hidden />;
}
