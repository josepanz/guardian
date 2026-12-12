// Marco de la consola: menú según permisos, selector de tenant, aviso de step-up y cierre de sesión.
// Accesibilidad: enlace "ir al contenido", landmarks, y el `<h1>` recibe el foco en cada pantalla.
import { useEffect, useRef, type ReactNode } from "react";
import { ROUTES, type RouteName } from "../router";
import { useSession } from "../state/session";

export function Layout(props: {
  readonly route: RouteName;
  readonly title: string;
  readonly navigate: (path: string) => void;
  readonly children: ReactNode;
}) {
  const { me, can, stepUp, reauthenticate, logout, tenantId } = useSession();
  const heading = useRef<HTMLHeadingElement>(null);
  useEffect(() => {
    heading.current?.focus();
    document.title = `${props.title} · Guardian`;
  }, [props.title]);
  return (
    <div className="shell">
      <a className="skip-link" href="#main">
        Ir al contenido principal
      </a>
      <header className="topbar">
        <strong>Guardian · Consola</strong>
        <span className="who">
          {me.email}
          {tenantId !== me.tenant.id && ` · operando sobre ${tenantId}`}
        </span>
        <button
          type="button"
          className="secondary"
          onClick={() => {
            void logout();
          }}
        >
          Cerrar sesión
        </button>
      </header>
      <nav aria-label="Secciones">
        <ul>
          {ROUTES.filter((r) => r.permission === undefined || can(r.permission)).map((r) => (
            <li key={r.name}>
              <a
                href={r.path}
                aria-current={props.route === r.name ? "page" : undefined}
                onClick={(e) => {
                  e.preventDefault();
                  props.navigate(r.path);
                }}
              >
                {r.title}
              </a>
            </li>
          ))}
        </ul>
      </nav>
      <main id="main">
        {stepUp !== undefined && (
          <section aria-label="Reautenticación requerida" className="stepup">
            <p>
              Esta operación requiere verificar tu identidad otra vez (más fuerte o más reciente).
            </p>
            <button type="button" onClick={reauthenticate}>
              Verificar de nuevo
            </button>
          </section>
        )}
        <h1 ref={heading} tabIndex={-1}>
          {props.title}
        </h1>
        {props.children}
      </main>
    </div>
  );
}
