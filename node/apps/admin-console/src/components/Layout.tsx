// Marco de la consola. Contrato público de theming (docs/THEMING.md): la raíz es
// `.gd-shell[data-gd-screen="admin-<pantalla>"]` y todo lo visible usa clases `gd-*` estables; los
// overrides `screens.<screenId>` del branding de plataforma se aplican sobre esa raíz (variables CSS
// por CSSOM, sin estilos en línea). Menú según permisos, selector de tenant, aviso de step-up y
// cierre de sesión. Accesibilidad: enlace "ir al contenido", landmarks, y el `<h1>` recibe el foco
// en cada pantalla.
import { useEffect, useLayoutEffect, useRef, type ReactNode } from "react";
import { useBranding } from "../branding/BrandingBoundary";
import { ROUTES, type RouteName } from "../router";
import { useSession } from "../state/session";

export function Layout(props: {
  readonly route: RouteName;
  readonly title: string;
  readonly navigate: (path: string) => void;
  readonly children: ReactNode;
}) {
  const { me, can, stepUp, reauthenticate, logout, tenantId } = useSession();
  const { applyTo } = useBranding();
  const shell = useRef<HTMLDivElement>(null);
  const heading = useRef<HTMLHeadingElement>(null);
  const screenId = ROUTES.find((r) => r.name === props.route)?.screenId ?? "admin-home";
  useEffect(() => {
    heading.current?.focus();
    document.title = `${props.title} · Guardian`;
  }, [props.title]);
  useLayoutEffect(() => {
    if (shell.current !== null) applyTo(shell.current, screenId);
  }, [applyTo, screenId]);
  return (
    <div ref={shell} className="gd-shell" data-gd-screen={screenId}>
      <a className="gd-skip-link" href="#main">
        Ir al contenido principal
      </a>
      <header className="gd-topbar">
        <strong>Guardian · Consola</strong>
        <span className="gd-who">
          {me.email}
          {tenantId !== me.tenant.id && ` · operando sobre ${tenantId}`}
        </span>
        <button
          type="button"
          className="gd-button gd-button--secondary"
          onClick={() => {
            void logout();
          }}
        >
          Cerrar sesión
        </button>
      </header>
      <nav className="gd-nav" aria-label="Secciones">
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
      <main id="main" className="gd-main">
        {stepUp !== undefined && (
          <section aria-label="Reautenticación requerida" className="gd-stepup">
            <p>
              Esta operación requiere verificar tu identidad otra vez (más fuerte o más reciente).
            </p>
            <button className="gd-button" type="button" onClick={reauthenticate}>
              Verificar de nuevo
            </button>
          </section>
        )}
        <h1 className="gd-title" ref={heading} tabIndex={-1}>
          {props.title}
        </h1>
        {props.children}
      </main>
    </div>
  );
}
